use super::*;
use crate::call::{join_video, split_video, CallStream, PacketError, VIDEO, VIDEO_STEP, VOICE};
use crate::ticket::{
    blind, blind_factor, sign_blinded, ticket_point, ticket_public, ticket_secret, unblind,
    verify_tickets, Shown, Signed, TicketError,
};
use bls12_381::{G1Affine, G2Affine, Scalar};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}
fn fill(tag: &str, n: u64) -> Hash {
    h(&[b"BDLM_VECTOR_V1", tag.as_bytes(), &n.to_le_bytes()])
}
fn bytes(tag: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut n = 0;
    while out.len() < len {
        out.extend_from_slice(&fill(tag, n));
        n += 1;
    }
    out.truncate(len);
    out
}
fn item(n: u64, slot: u16, body: Vec<u8>) -> Item {
    let owner = SigningKey::from_bytes(&owner_seed(&fill("owner-root", 0), n))
        .verifying_key()
        .to_bytes();
    Item {
        slot,
        salt: fill("salt", n)[..16].try_into().unwrap(),
        kind: 1,
        part: 0,
        parts: 1,
        digest: sha(&body),
        content_len: body.len() as u64,
        owner,
        owner_blind: fill("owner-blind", n)[..16].try_into().unwrap(),
        meta: format!("name-{n}").into_bytes(),
        body,
    }
}
fn volume(items: &[Item], no: u64) -> Frame {
    let raw = encode_items(items);
    Frame {
        volume_no: no,
        blind: fill("blind", no),
        refs: vec![(RefKind::Public, fill("brain", 0))],
        codec: 0,
        raw_len: raw.len() as u64,
        payload: raw,
    }
}
fn three() -> Vec<Item> {
    vec![
        item(0, 7, b"a private note".to_vec()),
        item(1, 4_095, bytes("photo", 90_000)),
        item(2, 0, Vec::new()),
    ]
}

#[test]
fn the_three_classes_have_exact_lengths() {
    for (c, object, inner) in [
        (Class::S, 186_304, 186_181),
        (Class::M, 1_490_432, 1_489_989),
        (Class::L, 11_923_456, 11_920_468),
    ] {
        assert_eq!((c.object_len(), c.inner_len()), (object, inner));
        for frame_len in [40usize, inner / 2, inner] {
            let mut f = volume(&[], 1);
            f.payload.clear();
            let over = f.encode().len();
            f.payload = vec![7; frame_len.saturating_sub(over + 9).max(1)];
            f.raw_len = f.payload.len() as u64;
            let sealed = seal(c, &f.encode(), &ContentKey([1; 32]), &[2; 32]).unwrap();
            assert_eq!(sealed.len(), object);
            assert_eq!(open(&sealed, &ContentKey([1; 32])).unwrap(), f);
        }
        assert_eq!(
            seal(c, &vec![3; inner + 1], &ContentKey([1; 32]), &[2; 32]),
            Err(VolumeRefusal::Size)
        );
    }
}

#[test]
fn a_volume_opens_with_its_key_and_refuses_every_change() {
    let f = volume(&three(), 5);
    let key = VolumeKeys::new(&fill("archive", 0)).key(5).unwrap();
    let sealed = seal(Class::S, &f.encode(), &key, &fill("object-salt", 5)).unwrap();
    let back = open(&sealed, &key).unwrap();
    assert_eq!(decode_items(&back.payload).unwrap(), three());
    assert_eq!(
        open(&sealed, &ContentKey([9; 32])),
        Err(VolumeRefusal::Seal)
    );
    for at in (0..sealed.len())
        .step_by(997)
        .chain([3, 8, 43, 75, sealed.len() - 1])
    {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(open(&bad, &key).is_err(), "byte {at}");
    }
    let mut dirty = f.encode();
    dirty.push(1);
    let k = seal(Class::S, &dirty, &key, &[1; 32]).unwrap();
    assert_eq!(open(&k, &key), Err(VolumeRefusal::Padding));
}

#[test]
fn nothing_outside_the_seal_tells_what_is_inside() {
    // One short note and a full volume: same length, same header but the
    // digest, no byte in common beyond chance.
    let key = VolumeKeys::new(&fill("archive", 0)).key(1).unwrap();
    let small = seal(
        Class::S,
        &volume(&three()[..1], 1).encode(),
        &key,
        &fill("s", 1),
    )
    .unwrap();
    let mut f = volume(&[], 1);
    f.payload = bytes("full", 180_000);
    f.raw_len = 180_000;
    let full = seal(Class::S, &f.encode(), &key, &fill("s", 2)).unwrap();
    assert_eq!(small.len(), full.len());
    assert_eq!((&small[..8], &small[40..43]), (&full[..8], &full[40..43]));
    let same = small[43..]
        .iter()
        .zip(&full[43..])
        .filter(|(a, b)| a == b)
        .count();
    assert!((500..1_000).contains(&same), "{same}");
}

#[test]
fn a_birth_proof_names_one_nft_and_hides_the_count() {
    let items = three();
    let f = volume(&items, 5);
    let on_chain = f.meta_commitment(&items).unwrap();
    for i in &items {
        let p = birth_proof(&f, &items, i).unwrap();
        verify_birth(&on_chain, &i.state(), &p).unwrap();
        assert_eq!(
            verify_birth(&on_chain, &items[0].id(), &p),
            Err(VolumeRefusal::Proof)
        );
        let mut wrong = p.clone();
        wrong.slot ^= 1;
        assert_eq!(
            verify_birth(&on_chain, &i.state(), &wrong),
            Err(VolumeRefusal::Proof)
        );
        // The binding in the proof does not open the empty slots.
        assert_ne!(p.binding, f.blind);
    }
    let mut twice = items.clone();
    twice[1].slot = twice[0].slot;
    assert!(ItemTree::new(&f.blind, &twice).is_err());
    assert_eq!(
        decode_items(&encode_items(&twice)),
        Err(VolumeRefusal::Table)
    );
}

/// The secrets of the board, what was blinded, the answers and the ticket.
type Sale = (Vec<Scalar>, [u8; 48], Vec<(u8, [u8; 48])>, Signed);

/// Seven members, and a ticket of season 12 and class 1 on network 45261,
/// signed by members 0, 2, 3, 5 and 6.
fn sold(owner: &Hash) -> Sale {
    let secrets: Vec<Scalar> = (0..7)
        .map(|m| ticket_secret(&fill("board", m), 12, 1))
        .collect();
    let factor = blind_factor(&fill("blind-factor", 1));
    let sent = blind(&ticket_point(45_261, 12, 1, owner), &factor);
    let answers: Vec<(u8, [u8; 48])> = [0u8, 2, 3, 5, 6]
        .iter()
        .map(|m| (*m, sign_blinded(&secrets[usize::from(*m)], &sent).unwrap()))
        .collect();
    let signed = unblind(&answers, &factor).unwrap();
    (secrets, sent, answers, signed)
}

#[test]
fn a_ticket_opens_only_under_the_name_it_was_blinded_for() {
    let owner = item(1, 0, vec![]).owner;
    let (secrets, sent, answers, signed) = sold(&owner);
    let point = ticket_point(45_261, 12, 1, &owner);
    assert_ne!(sent, G1Affine::from(point).to_compressed());
    let keys: [G2Affine; 7] = std::array::from_fn(|i| ticket_public(&secrets[i]));
    let board = |season, class| ((season, class) == (12, 1)).then_some(keys);
    let shown = |names: Hash, signed: Signed| Shown {
        season: 12,
        class: 1,
        names,
        members: signed.members,
        signature: signed.signature,
    };
    let good = shown(owner, signed);
    assert_eq!(verify_tickets(45_261, &[good], board), Ok(()));
    let other = shown(item(2, 0, vec![]).owner, signed);
    assert_eq!(
        verify_tickets(45_261, &[other], board),
        Err(TicketError::Signature)
    );
    assert_eq!(
        verify_tickets(1, &[good], board),
        Err(TicketError::Signature)
    );
    for (season, class) in [(13, 1), (12, 2)] {
        let moved = Shown {
            season,
            class,
            ..good
        };
        assert_eq!(
            verify_tickets(45_261, &[moved], |_, _| Some(keys)),
            Err(TicketError::Signature)
        );
    }
    let factor = blind_factor(&fill("blind-factor", 1));
    let four = shown(owner, unblind(&answers[..4], &factor).unwrap());
    assert_eq!(
        verify_tickets(45_261, &[four], board),
        Err(TicketError::Shape)
    );
    let twice = [&answers[..], &answers[..1]].concat();
    assert_eq!(unblind(&twice, &factor), Err(TicketError::Shape));
    let zero = G1Affine::identity().to_compressed();
    assert_eq!(sign_blinded(&secrets[0], &zero), Err(TicketError::Shape));
    assert_eq!(
        sign_blinded(&secrets[0], &[0x8f; 48]),
        Err(TicketError::Shape)
    );
    let lie = Shown {
        members: good.members | 0b10,
        ..good
    };
    assert_eq!(
        verify_tickets(45_261, &[lie], board),
        Err(TicketError::Signature)
    );
}

#[test]
fn a_call_packet_opens_once_and_every_voice_packet_has_one_length() {
    let (secret, me) = (fill("call", 0), fill("me", 0));
    let tx = CallStream::new(&secret, &me, 0);
    let mut rx = CallStream::new(&secret, &me, 0);
    let packets: Vec<Vec<u8>> = (0..200)
        .map(|s| tx.seal(s, &[s as u8; VOICE]).unwrap())
        .collect();
    assert!(packets.iter().all(|p| p.len() == VOICE + 21));
    for s in [0usize, 2, 1, 5, 3, 199, 150, 136] {
        assert_eq!(rx.open(&packets[s]).unwrap().0, s as u32);
        assert_eq!(rx.open(&packets[s]), Err(PacketError::Replay));
    }
    assert_eq!(rx.open(&packets[100]), Err(PacketError::Replay));
    let mut other = CallStream::new(&secret, &fill("you", 0), 0);
    assert_eq!(other.open(&packets[7]), Err(PacketError::Seal));
    for len in [0usize, 1, 252, 253, 1_020, 1_021, 5_000] {
        let frame = bytes("frame", len);
        let packets = split_video(&frame).unwrap();
        assert!(packets
            .iter()
            .all(|p| p.len() <= VIDEO && p.len() % VIDEO_STEP == 0));
        assert_eq!(join_video(&packets).unwrap(), frame);
        assert_eq!(
            packets.concat().len(),
            (len + 4).next_multiple_of(VIDEO_STEP)
        );
    }
    let mut dirty = split_video(b"x").unwrap();
    dirty[0][200] = 1;
    assert_eq!(join_video(&dirty), Err(PacketError::Padding));
}

#[test]
fn a_forgotten_volume_key_cannot_be_derived_again() {
    let whole = VolumeKeys::new(&fill("archive", 0));
    let mut kept = whole.clone();
    for (i, n) in [5u32, 0, u32::MAX, 4, 1 << 31].into_iter().enumerate() {
        kept.forget(n);
        kept.forget(n);
        assert_eq!(kept.key(n), None);
        assert!(kept.branches() <= 32 * (i + 1));
    }
    let lost = [5u32, 0, u32::MAX, 4, 1 << 31];
    for n in (0..64).chain([u32::MAX - 1, (1 << 31) + 1, (1 << 31) - 1]) {
        let expected = if lost.contains(&n) {
            None
        } else {
            whole.key(n)
        };
        assert_eq!(kept.key(n), expected, "volume {n}");
    }
}

#[test]
fn the_volume_vectors_are_byte_for_byte_those_of_the_second_implementation() {
    let items = three();
    let f = volume(&items, 5);
    let key = VolumeKeys::new(&fill("archive", 0)).key(5).unwrap();
    let sealed = |c| seal(c, &f.encode(), &key, &fill("object-salt", 5)).unwrap();
    let (_, sent, _, signed) = sold(&items[1].owner);
    let point = ticket_point(45_261, 12, 1, &items[1].owner);
    let packet = CallStream::new(&fill("call", 0), &fill("me", 0), 0)
        .seal(41, &[0x55; VOICE])
        .unwrap();
    let ticket = format!("{:02x} {}", signed.members, hx(&signed.signature));
    let all = [
        (hx(&key.0), "1d70a50ac4a73e1b28235898c0650f9197c8c75ff1eb053a9f4ee6128eaeb065"),
        (hx(&circle_tag(&fill("name", 0), 3)), "b687be5c72330c747e565b0a3fdcbd9438b15db2c2957429403a4513743b4d1d"),
        (hx(&owner_seed(&fill("owner-root", 0), 1)), "5ab2825299276bf722cd1f47e010f8b8460196c9a4b1a38b769f3ba7019485f1"),
        (hx(&items[1].owner), "67bbb7974461cc9110230f0f8d82353e57d5709429d6b77d0b354bc0898a05e1"),
        (hx(&items[1].id()), "78988ef1c1270ac0bdb5c09207a5f45bf3885dc957454bdea207ffd1a1dd8e68"),
        (hx(&items[1].state()), "863005c5db6fdb9a2427ab278b1a99d4e25cb2a246f4cd9244574df7b6921a65"),
        (hx(&f.meta_commitment(&items).unwrap()), "411469b732cc9c37e6a9d580a3c15c13a3a2daba1b754f3413ccddcec6d82a9a"),
        (hx(&sha(&f.encode())), "d54f4ae9d46fe6f1c50449f7cdd88fa28cb2932261603d31bfeb37aa932f9ce9"),
        (hx(&sha(&sealed(Class::S))), "6468c1b7606baa3ae1fb832cd79b2bd99d1a405f71a66d0ba0b5cb234a8d6350"),
        (hx(&sealed(Class::S)[..43]), "42440101000000003f54c3533a0c5f92cf574927d4f313974eae2c0b186b741515fffb931d4d2c6a95af0b"),
        (hx(&sha(&sealed(Class::M))), "80049793fb3450e4fa99e3f5b0d521d7ae82b0f58e52f5dbba19d6a86ad37906"),
        (hx(&sha(&sealed(Class::L))), "cded5893a29a6e1ed8e857dcd037f41cff3d6be678d69d7ba1afc83457fb9d30"),
        (hx(&G1Affine::from(point).to_compressed()), "a4b71b23b3ddf1dc237af9ad183f1691fc1898996e1052feec708a847a9345f72abc8efece3ec5b87b8d0b74b1007dad"),
        (hx(&sent), "9294d1bb3792b5084da9a3f218d241636ebd5a5160c24393defbf72ac0792b6ebcf0ea111c8180d0eb5ca0693700ec55"),
        (ticket, "6d a4b0e40e2f4175d64c6c2044b45124d4e4a89bf8b861c4269f36d2ab1e456acee91a84c37a517826eafc911eb7b98636"),
        (hx(&sha(&packet)), "d19fa034102a606f3053558988a099c5edffb4c4679c59a32aac75574031f28e"),
    ];
    for (got, expected) in all {
        assert_eq!(got, expected);
    }
}

#[test]
fn an_xl_volume_is_sixty_four_whole_segments() {
    let p0 = crate::limits::Profile::P0;
    assert_eq!(Class::Xl.object_len() as u64, 64 * p0.segment_bytes());
    assert_eq!(Class::Xl.object_len(), 763_101_184);
    for class in Class::ALL {
        let header = class.object_len() - class.payload_len();
        assert_eq!(header, 40 + varint::len(class.payload_len() as u64));
        let slices = class.inner_len().div_ceil(CHUNK);
        assert_eq!(class.inner_len() + 32 + TAG * slices, class.payload_len());
        assert_eq!(class.ticket().bytes(), class.object_len() as u64);
        assert_eq!(Class::of_ticket(class.ticket()), Some(class));
    }
}

#[test]
fn a_player_opens_the_slice_it_shows_and_no_more() {
    let f = volume(&three(), 5);
    let key = ContentKey([1; 32]);
    let sealed = seal(Class::S, &f.encode(), &key, &[2; 32]).unwrap();
    let opener = Opener::new(Class::S, &sealed[..OPENER_BYTES], &key).unwrap();
    assert_eq!(opener.slices(), 3);
    let whole = f.encode();
    let second = opener.open(1, &sealed[opener.range(1).unwrap()]).unwrap();
    let mine = CHUNK..whole.len().min(2 * CHUNK);
    assert_eq!(second[..mine.len()], whole[mine]);
    // a slice opens in its own place alone
    assert_eq!(
        opener.open(0, &sealed[opener.range(1).unwrap()]),
        Err(VolumeRefusal::Seal)
    );
    assert_eq!(opener.range(2).map(|r| r.end), Some(sealed.len()));
    assert_eq!(opener.range(3), None);
    assert!(is_volume(&sealed) && !is_volume(&sealed[1..]));
}

#[test]
fn a_birth_proof_has_one_encoding() {
    let items = three();
    let f = volume(&items, 5);
    let proof = birth_proof(&f, &items, &items[1]).unwrap();
    let bytes = proof.encode();
    assert_eq!(bytes.len(), BirthProof::BYTES);
    assert_eq!(BirthProof::decode(&bytes), Ok(proof));
    for len in 0..bytes.len() {
        assert!(BirthProof::decode(&bytes[..len]).is_err());
    }
    let long = [&bytes[..], &[0; 32]].concat();
    assert!(BirthProof::decode(&long).is_err());
}
