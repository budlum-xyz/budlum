use super::super::limits::BudLimits;
use super::*;

const GATEWAY: Address = [7u8; 32];

fn builder(own: bool) -> VolumeBuilder {
    VolumeBuilder::new(GATEWAY, own, &BudLimits::default(), Box::new(ZstdBlocks))
}

/// Text that repeats a little, `len` bytes of it, different for every `seed`.
fn text(seed: u64, len: usize) -> Vec<u8> {
    (0u64..)
        .flat_map(|i| {
            format!(
                "{{\"id\":{},\"v\":{}}}\n",
                seed,
                (seed ^ i).wrapping_mul(2_654_435_761)
            )
            .into_bytes()
        })
        .take(len)
        .collect()
}

fn owner(n: u64) -> Address {
    let mut a = [0u8; 32];
    a[..8].copy_from_slice(&(n + 1).to_le_bytes());
    a
}

fn proof_of(volume: &OpenVolume, index: u32) -> MemberProof {
    volume.proof(index).expect("a member")
}

fn filled(members: u64, len: usize, owners: u64) -> BuiltVolume {
    let mut b = builder(false);
    for i in 0..members {
        b.push(owner(i % owners), false, &text(i, len))
            .expect("room");
    }
    b.finish().expect("members")
}

#[test]
fn every_member_reads_back_from_a_finished_volume() {
    let lens = [1usize, 100, 65_535, 65_536, 65_537, 300_000];
    let mut b = builder(false);
    for (i, len) in lens.iter().enumerate() {
        b.push(owner(i as u64 % 2), false, &text(i as u64, *len))
            .unwrap();
    }
    let built = b.finish().unwrap();
    let open = OpenVolume::open_checked(&built.content, &built.set, &GATEWAY, &ZstdBlocks).unwrap();
    for (i, len) in lens.iter().enumerate() {
        assert_eq!(open.member(i as u32), Some(text(i as u64, *len).as_slice()));
    }
    assert_eq!(open.member(lens.len() as u32), None);
}

#[test]
fn a_member_is_proven_by_its_row_and_path() {
    for members in [1u64, 2, 3, 5, 8, 13] {
        let built = filled(members, 90, 3);
        let open = OpenVolume::open(&built.content, &ZstdBlocks).unwrap();
        for i in 0..members as u32 {
            let proof = proof_of(&open, i);
            assert!(verify_member(&built.set, &proof), "{i} of {members}");
            // One member has one place and one path.
            for other in 0..members as u32 {
                if other != i {
                    let moved = MemberProof {
                        index: other,
                        ..proof.clone()
                    };
                    assert!(
                        !verify_member(&built.set, &moved),
                        "{i} at {other} of {members}"
                    );
                }
            }
            let mut longer = proof.clone();
            longer.path.push(None);
            assert!(!verify_member(&built.set, &longer));
        }
    }
}

#[test]
fn a_member_row_cannot_be_forged_under_another_root() {
    let one = filled(9, 90, 3);
    let two = filled(10, 90, 3);
    let proof = proof_of(&OpenVolume::open(&one.content, &ZstdBlocks).unwrap(), 4);
    assert!(verify_member(&one.set, &proof));
    assert!(!verify_member(&two.set, &proof));
    let mut forged = proof.clone();
    forged.row.owner = owner(77);
    assert!(!verify_member(&one.set, &forged));
    let mut forged = proof.clone();
    forged.row.len += 1;
    assert!(!verify_member(&one.set, &forged));
    let mut forged = proof.clone();
    forged.row.flags = MEMBER_SEALED;
    assert!(!verify_member(&one.set, &forged));
    let mut forged = proof.clone();
    forged.content[0] ^= 1;
    assert!(!verify_member(&one.set, &forged));
    // The set's own numbers are under the root too.
    for set in [
        MemberSet {
            bytes: one.set.bytes + 1,
            ..one.set
        },
        MemberSet {
            own: true,
            ..one.set
        },
        MemberSet {
            count: 10,
            ..one.set
        },
    ] {
        assert!(!verify_member(&set, &proof));
    }
}

#[test]
fn a_member_row_carries_no_content_digest() {
    let built = filled(200, 120, 4);
    for i in 0..200 {
        let digest = ContentId::public(&text(i, 120)).digest;
        assert!(!built.content.windows(32).any(|w| w == digest));
    }
}

#[test]
fn the_member_root_rebuilds_from_the_volume_bytes() {
    let built = filled(777, 60, 20);
    let open = OpenVolume::open(&built.content, &ZstdBlocks).unwrap();
    assert_eq!(open.set(false), built.set);
    let mut tree = Frontier::default();
    for leaf in open.leaves() {
        tree.push(*leaf);
    }
    assert_eq!(tree.root(built.set.bytes, false), built.set.root);
    assert_eq!(tree.count(), 777);
}

#[test]
fn the_table_costs_at_most_twenty_six_bytes_a_member_at_ten_thousand() {
    // A tenth as many owners as members, as a social feed has.
    let built = filled(10_000, 100, 1_000);
    let index = VolumeIndex::read(&built.content, built.content.len() as u64).unwrap();
    let head = index.blocks.first().unwrap().at;
    assert!(head <= 26 * 10_000, "{head} bytes");
}

#[test]
fn a_volume_never_grows_past_its_ceiling() {
    let mut b = builder(false);
    let limit = BudLimits::default().volume_bytes - OBJECT_HEADER_ROOM;
    let mut state = 1u64;
    let mut noise = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    };
    let mut members = 0u64;
    loop {
        let member = noise(200_000);
        match b.push(owner(members), false, &member) {
            Ok(_) => members += 1,
            Err(e) => {
                assert_eq!(e, VolumeError::Full);
                break;
            }
        }
    }
    let said = b.content_len();
    let built = b.finish().unwrap();
    assert!(built.content.len() as u64 <= said && said <= limit);
    assert_eq!(u64::from(built.set.count), members);
}

#[test]
fn a_sealed_member_never_enters_another_owners_volume() {
    let mut shared = builder(false);
    assert_eq!(
        shared.push(owner(1), true, b"sealed"),
        Err(VolumeError::ForeignMember)
    );
    assert_eq!(
        shared.push(GATEWAY, true, b"sealed"),
        Err(VolumeError::ForeignMember)
    );
    let mut own = builder(true);
    assert_eq!(
        own.push(owner(1), false, b"open"),
        Err(VolumeError::ForeignMember)
    );
    own.push(GATEWAY, true, b"sealed").unwrap();
    let built = own.finish().unwrap();
    // Whoever codes a volume by hand is caught when it is opened.
    let claim = MemberSet {
        root: OpenVolume::open(&built.content, &ZstdBlocks)
            .unwrap()
            .set(false)
            .root,
        own: false,
        ..built.set
    };
    assert_eq!(
        OpenVolume::open_checked(&built.content, &claim, &GATEWAY, &ZstdBlocks),
        Err(VolumeError::ForeignMember)
    );
    assert_eq!(
        OpenVolume::open_checked(&built.content, &built.set, &owner(1), &ZstdBlocks),
        Err(VolumeError::ForeignMember)
    );
}

#[test]
fn a_member_outside_the_limits_is_refused() {
    let mut b = builder(false);
    let max = DEFAULT_MEMBER_MAX_BYTES as usize;
    assert!(matches!(
        b.push(owner(0), false, &[]),
        Err(VolumeError::MemberLength { len: 0, .. })
    ));
    assert!(matches!(
        b.push(owner(0), false, &vec![1; max + 1]),
        Err(VolumeError::MemberLength { .. })
    ));
    assert!(b.is_empty());
    b.push(owner(0), false, &vec![1; max]).unwrap();
    assert_eq!(builder(false).finish(), Err(VolumeError::Empty));
}

#[test]
fn a_volume_has_one_encoding() {
    let built = filled(3, 40, 3);
    let read = |bytes: &[u8]| VolumeIndex::read(bytes, bytes.len() as u64);
    assert!(read(&built.content).is_ok());
    // Magic, a cut, a byte too many.
    let mut bad = built.content.clone();
    bad[0] ^= 1;
    assert!(read(&bad).is_err());
    for cut in 0..built.content.len() {
        assert!(read(&built.content[..cut]).is_err(), "cut at {cut}");
    }
    let mut long = built.content.clone();
    long.push(0);
    assert!(read(&long).is_err());
    // The first owner's place is 0 and new; a second listing of an owner is
    // refused.
    let head = 4 + 1 + 1 + varint::len(built.set.bytes);
    assert_eq!(built.content[head], 0);
    let mut twice = built.content.clone();
    let first: Vec<u8> = twice[head + 1..head + 33].to_vec();
    twice[head + 34..head + 66].copy_from_slice(&first);
    assert_eq!(
        read(&twice),
        Err(VolumeError::Malformed("an owner is listed twice"))
    );
}

#[test]
fn a_reader_never_allocates_for_a_count_the_bytes_cannot_hold() {
    let mut lie = VOLUME_MAGIC.to_vec();
    varint::write(&mut lie, u64::from(ZSTD));
    varint::write(&mut lie, MAX_VOLUME_MEMBERS);
    varint::write(&mut lie, MAX_VOLUME_MEMBERS);
    assert_eq!(
        VolumeIndex::read(&lie, lie.len() as u64),
        Err(VolumeError::Malformed("the table ends early"))
    );
}

#[test]
fn a_half_empty_volume_compacts_and_keeps_every_leaf() {
    let built = filled(300, 700, 5);
    let open = OpenVolume::open(&built.content, &ZstdBlocks).unwrap();
    let mut gone = GoneBits::new();
    for i in (0..300).filter(|i| i % 3 != 0) {
        assert!(gone.burn(i));
        assert!(!gone.burn(i));
    }
    assert_eq!(gone.count(), 200);
    let mut next = builder(false);
    open.compact_into(|i| gone.has(i), &mut next).unwrap();
    let next = next.finish().unwrap();
    let moved = OpenVolume::open(&next.content, &ZstdBlocks).unwrap();
    assert_eq!(moved.leaves().len(), 100);
    for i in (0..300u32).step_by(3) {
        let at = i - gone.before(i);
        assert_eq!(moved.digests[at as usize], open.digests[i as usize]);
        assert_eq!(moved.leaves()[at as usize], open.leaves()[i as usize]);
        assert_eq!(moved.member(at), open.member(i));
    }
}

#[test]
fn a_member_is_read_from_the_blocks_that_hold_it() {
    let built = filled(400, 5_000, 5);
    let index = VolumeIndex::read(&built.content, built.content.len() as u64).unwrap();
    for i in [0u32, 13, 14, 200, 399] {
        let (blocks, range) = index.locate(i).unwrap();
        assert!(blocks.len() <= 2);
        let first = blocks.first().unwrap().at as usize;
        let last = blocks.last().unwrap();
        let stored = &built.content[first..last.at as usize + last.stored as usize];
        let bytes = open_blocks(index.codec, blocks, stored, range, &ZstdBlocks).unwrap();
        assert_eq!(bytes, text(u64::from(i), 5_000));
    }
    assert_eq!(index.locate(400), Err(VolumeError::NoMember));
}

#[test]
fn members_of_one_bucket_end_together_and_never_early() {
    for (expires, day, end) in [(1, 10, 300), (300, 10, 300), (301, 10, 600), (5, 0, 5)] {
        assert_eq!(bucket_end(expires, day), end);
        assert!(bucket_end(expires, day) >= expires);
    }
}
