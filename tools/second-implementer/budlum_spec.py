"""Budlum settlement standards: an independent implementation of the published documents.

This module is the "second implementer" the standard's exit criterion demands. It is
written ONLY from `docs/standards/*.md` in the product repository - it does not import,
read, or imitate the node's Rust sources. Its purpose:

  1. prove the documents are complete enough to build a verifier from (a spec that
     cannot be implemented from its own text is not a standard);
  2. generate and verify the published test vectors from a different language, different
     hash library and different author than the production code, so a shared
     misreading cannot hide in a single implementation;
  3. keep the negative cases honest: every rejection here is a real rejection of a
     real forgery, not an assertion that the code "should" fail.

Keccak-256 is implemented here from FIPS 202 rather than imported, so that the digest
layer itself is part of what gets cross-checked against the published known answer.
Standard 4 uses SHA-256 from the Python standard library.
"""

from __future__ import annotations


# --------------------------------------------------------------------------------------
# Keccak-256 (FIPS 202, legacy `0x01` domain padding as used by Ethereum/Solidity)
# --------------------------------------------------------------------------------------

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(a: list[list[int]]) -> None:
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & _M64) & b[(x + 2) % 5][y])
        a[0][0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    """Keccak-256 with the legacy `0x01` pad byte (what Solidity's `keccak256` is)."""
    rate = 136  # 1088 bits
    state = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0x00)
    padded[-1] ^= 0x80
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f(state)
    out = bytearray()
    while len(out) < 32:
        i = len(out) // 8
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out[:32])


def sha3_256_padded(data: bytes) -> bytes:
    """Same permutation with the FIPS `0x06` pad: only the padding byte differs."""
    import hashlib

    return hashlib.sha3_256(data).digest()


# --------------------------------------------------------------------------------------
# Standard 1: the assurance bundle
# --------------------------------------------------------------------------------------

REVERSIBILITY = {
    "ProbabilisticWork": 0,
    "DataAvailabilitySampled": 1,
    "DeterministicQuorum": 2,
    "CryptographicValidity": 3,
}
# Tag 1 named a retired class: it is never written and a reader refuses it.
QUANTUM = {"Classical": 0, "Hash": 2}
PENDING_REASON = {
    "EvidenceMissing": 1,
    "AttestationUnbound": 2,
    "RuleNotSatisfied": 3,
    "BondUnverified": 4,
}
BPS_SCALE = 10_000
MIN_VALUE_SAFE_POW_CONFIRMATIONS = 6


def bundle_bytes(g: dict) -> bytes:
    """The 17-byte wire encoding of a bundle (standard 1, "Wire encoding")."""
    rev = g["reversibility"]
    tag = REVERSIBILITY[rev["kind"]]
    param = int(rev.get("param", 0)) if tag in (0, 1) else 0
    if tag in (2, 3) and int(rev.get("param", 0)):
        raise ValueError(f"{rev['kind']} must carry a zero parameter")
    att = g["attestation"]
    out = bytearray()
    out += bytes([tag])
    out += param.to_bytes(8, "big")
    out += bytes([QUANTUM[g["quantum_posture"]]])
    for key in ("state_root", "tx_root", "event_root", "parent"):
        out += bytes([1 if att[key] else 0])
    out += bytes([1 if g["slashable_backing"] else 0])
    bps = int(g["fault_tolerance_bps"])
    if bps > BPS_SCALE:
        raise ValueError("fault_tolerance_bps above the basis-point scale")
    out += bps.to_bytes(2, "big")
    assert len(out) == 17, len(out)
    return bytes(out)


def bundle_meet(a: dict, b: dict) -> dict:
    """Weakest-link fold: rank-min on tags, param-min inside a tag, AND on booleans."""
    ta, tb = REVERSIBILITY[a["reversibility"]["kind"]], REVERSIBILITY[b["reversibility"]["kind"]]
    if ta == tb:
        pa, pb = int(a["reversibility"].get("param", 0)), int(b["reversibility"].get("param", 0))
        rev = {"kind": a["reversibility"]["kind"], "param": min(pa, pb)} if ta in (0, 1) else {
            "kind": a["reversibility"]["kind"]}
    else:
        rev = (a if ta < tb else b)["reversibility"]
    qa, qb = QUANTUM[a["quantum_posture"]], QUANTUM[b["quantum_posture"]]
    att = {k: bool(a["attestation"][k] and b["attestation"][k])
           for k in ("state_root", "tx_root", "event_root", "parent")}
    return {
        "reversibility": dict(rev),
        "quantum_posture": (a if qa <= qb else b)["quantum_posture"],
        "attestation": att,
        "slashable_backing": bool(a["slashable_backing"] and b["slashable_backing"]),
        "fault_tolerance_bps": min(int(a["fault_tolerance_bps"]), int(b["fault_tolerance_bps"]),
                                   BPS_SCALE),
    }


def admits_cross_domain_value(g: dict) -> bool:
    """Standard 1's single decision point, transcribed from the document."""
    bps = int(g["fault_tolerance_bps"])
    if not g["attestation"]["event_root"] or bps == 0 or bps > BPS_SCALE:
        return False
    if g["slashable_backing"]:
        return True
    rev = g["reversibility"]
    if rev["kind"] == "CryptographicValidity":
        return True
    if rev["kind"] == "ProbabilisticWork":
        return int(rev.get("param", 0)) >= MIN_VALUE_SAFE_POW_CONFIRMATIONS
    return False


# --------------------------------------------------------------------------------------
# Standard 3: rows, bucket trees, certificates, inclusion proofs
# --------------------------------------------------------------------------------------

TAG_ROW = b"BDLM_FINALITY_CERT_ROW_V1"
TAG_LEAF = b"BDLM_FINALITY_CERT_LEAF_V1"
TAG_NODE = b"BDLM_FINALITY_CERT_NODE_V1"
TAG_EMPTY = b"BDLM_FINALITY_CERT_EMPTY_V1"
TAG_CERT = b"BDLM_FINALITY_CERT_V1"


def _u(n: int, w: int) -> bytes:
    return int(n).to_bytes(w, "big")


def row_digest(row: dict) -> bytes:
    pre = bytearray(TAG_ROW)
    pre += _u(row["domain_id"], 4)
    pre += _u(row["height"], 8)
    pre += _u(row["checkpoint_height"], 8)
    pre += bytes.fromhex(row["state_root"])
    adapter = row["adapter_id"].encode()
    pre += _u(min(len(adapter), 2**64 - 1), 8)
    pre += adapter
    pre += _u(row["adapter_version"], 4)
    pre += bytes.fromhex(row["finality_proof_hash"])
    pre += bytes.fromhex(row["guarantee_backing_hash"])
    pre += _u(row["bond_atoms"], 16)
    binds = int(row["binds"])
    if binds & ~0x0F:
        raise ValueError("binds carries a bit beyond the four commitments")
    pre += bytes([binds])
    group = row.get("independence_group_id")
    pre += bytes([0]) if group is None else bytes([1]) + _u(group, 4)
    pre += bundle_bytes(row["guarantee"])
    v = row["verdict"]
    if v["kind"] == "Established":
        pre += bytes([0]) + _u(0, 2)
    elif v["kind"] == "Refuted":
        pre += bytes([1]) + _u(v["code"], 2)
    elif v["kind"] == "Pending":
        pre += bytes([2]) + _u(PENDING_REASON[v["reason"]], 2)
    else:
        raise ValueError(f"unknown verdict {v['kind']!r}")
    return keccak256(bytes(pre))


def leaf(row_digest_: bytes) -> bytes:
    return keccak256(TAG_LEAF + row_digest_)


def node(left: bytes, right: bytes) -> bytes:
    return keccak256(TAG_NODE + left + right)


def empty_root() -> bytes:
    return keccak256(TAG_EMPTY)


def depth(n: int) -> int:
    d, m = 0, n
    while m > 1:
        m = -(-m // 2)
        d += 1
    return d


def bucket_root(rows: list[dict]) -> bytes:
    if not rows:
        return empty_root()
    level = [leaf(row_digest(r)) for r in rows]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(node(left, right))
        level = nxt
    return level[0]


def bucket_of(verdict: dict) -> str:
    return verdict["kind"]


MAX_CERTIFICATE_DOMAINS = 4096


def certificate_digest(rows: list[dict]) -> dict:
    """Recompute a whole certificate's committed values from its rows.

    The composition rules of standard 3 section 6 are enforced here, not assumed: a
    reference implementation that happily builds a certificate from a duplicate domain,
    two checkpoints or an empty set would make every negative vector vacuous.
    """
    if not rows:
        raise ValueError("empty_row_set: an empty certificate proves nothing")
    if len(rows) > MAX_CERTIFICATE_DOMAINS:
        raise ValueError("too_many_domains: exceeds the registry ceiling of 4096")
    seen = set()
    for r in rows:
        if r["domain_id"] in seen:
            raise ValueError(f"duplicate_domain: {r['domain_id']} appears twice")
        seen.add(r["domain_id"])
        if r["checkpoint_height"] != rows[0]["checkpoint_height"]:
            raise ValueError(
                f"conflicting_checkpoints: {r['domain_id']} seals checkpoint "
                f"{r['checkpoint_height']}, not {rows[0]['checkpoint_height']}"
            )
    for r in rows:
        if r["verdict"]["kind"] == "Established":
            att = r["guarantee"]["attestation"]
            if not all(att[k] for k in ("state_root", "tx_root", "event_root", "parent")):
                raise ValueError(f"Established row {r['domain_id']} does not bind all commitments")
            if int(r["guarantee"]["fault_tolerance_bps"]) == 0:
                raise ValueError(f"Established row {r['domain_id']} has zero fault tolerance")
            claimed = sum(1 << i for i, k in enumerate(("state_root", "tx_root", "event_root",
                                                          "parent")) if att[k])
            if int(r["binds"]) & claimed != claimed:
                raise ValueError(f"Established row {r['domain_id']} claims a binding it did "
                                 "not compute")
    by_bucket = {k: [] for k in ("Established", "Pending", "Refuted")}
    for r in rows:
        by_bucket[bucket_of(r["verdict"])].append(r)
    for v in by_bucket.values():
        v.sort(key=lambda r: r["domain_id"])
    roots = {k: bucket_root(v) for k, v in by_bucket.items()}
    folded = None
    for r in by_bucket["Established"]:
        folded = r["guarantee"] if folded is None else bundle_meet(folded, r["guarantee"])
    checkpoint = rows[0]["checkpoint_height"]
    pre = bytearray(TAG_CERT)
    pre += _u(checkpoint, 8)
    for k in ("Established", "Pending", "Refuted"):
        pre += _u(len(by_bucket[k]), 4)
    for k in ("Established", "Pending", "Refuted"):
        pre += roots[k]
    if folded is None:
        pre += bytes([0])
    else:
        pre += bytes([1]) + bundle_bytes(folded)
    return {
        "checkpoint_height": checkpoint,
        "counts": {k: len(v) for k, v in by_bucket.items()},
        "roots": {k: v.hex() for k, v in roots.items()},
        "folded_guarantee": folded,
        "certificate_digest": keccak256(bytes(pre)).hex(),
        "row_digests": {r["domain_id"]: row_digest(r).hex() for r in rows},
    }


def build_proof(rows: list[dict], domain_id: int) -> dict:
    """Produce the inclusion proof of one row, exactly as the document defines it."""
    cert = certificate_digest(rows)
    target = next(r for r in rows if r["domain_id"] == domain_id)
    bucket = bucket_of(target["verdict"])
    rows_b = sorted([r for r in rows if bucket_of(r["verdict"]) == bucket],
                    key=lambda r: r["domain_id"])
    idx = next(i for i, r in enumerate(rows_b) if r["domain_id"] == domain_id)
    level = [leaf(row_digest(r)) for r in rows_b]
    siblings, cursor = [], idx
    while len(level) > 1:
        sib = cursor + 1 if cursor % 2 == 0 else cursor - 1
        if sib >= len(level):
            sib = cursor
        siblings.append(level[sib].hex())
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(node(left, right))
        level, cursor = nxt, cursor // 2
    return {
        "bucket": bucket,
        "leaf_index": idx,
        "leaf_count": len(rows_b),
        # rows_b, not rows: leaf_index is bucket-local. Indexing the global list with a
        # bucket-local position yields a well-formed proof of the WRONG row - it opens
        # against nothing and every honest-path test still passes.
        "entry": rows_b[idx],
        "siblings": siblings,
        "expected_bucket_root": cert["roots"][bucket],
    }


def verify_proof(proof: dict) -> bool:
    """The document's verifier. Written to reject, not to accept."""
    if proof["leaf_count"] == 0 or proof["leaf_index"] >= proof["leaf_count"]:
        return False
    if proof["bucket"] != bucket_of(proof["entry"]["verdict"]):
        return False
    sibs = [bytes.fromhex(s) for s in proof["siblings"]]
    if len(sibs) != depth(proof["leaf_count"]):
        return False
    acc = leaf(row_digest(proof["entry"]))
    cursor, width = proof["leaf_index"], proof["leaf_count"]
    for s in sibs:
        odd_tail = (width % 2 == 1) and (cursor == width - 1)
        if odd_tail != (s == acc):
            return False
        acc = node(acc, s) if cursor % 2 == 0 else node(s, acc)
        cursor, width = cursor // 2, -(-width // 2)
    return acc == bytes.fromhex(proof["expected_bucket_root"])


# --------------------------------------------------------------------------------------
# Standard 4: the EVM dual-seal finality proof (`evm-ldf`)
#
# A different hash family from standard 3: SHA-256 over length-prefixed fields with
# LITTLE-endian integers. The two standards are not interchangeable.
# --------------------------------------------------------------------------------------

import hashlib as _hashlib

LANE_A_TAG = 0xA0
LANE_B_TAG = 0xB0
LANE_SET_DOMAIN = b"BDLM_LANE_SET_V1"
PRECOMMIT_DOMAIN = b"BUDLUM_PRECOMMIT_V2"
BLS_SCHEME = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
BLS_EXPORT_KEY_LEN = 96
LMS_PUBLIC_KEY_LEN = 56
# RFC 8554 LMS types 5 to 8 are trees of height 5, 10, 15 and 20.
LMS_TYPE_BASE = 4
# A slot spends two leaves: 0 the block message, 1 the finality message.
LANE_ROLES = 2
FINALITY_ROLE = 1


def hash_fields(fields) -> bytes:
    """SHA-256 over, per field, its u64 little-endian length then its bytes."""
    digest = _hashlib.sha256()
    for field in fields:
        field = bytes(field)
        digest.update(len(field).to_bytes(8, "little"))
        digest.update(field)
    return digest.digest()


def lane_a_key_digest(key: dict) -> bytes:
    """A lane A hash-based key: row byte, parameter, tree root, window and era start."""
    param = bytes.fromhex(key["param"])
    if len(param) != 16:
        raise ValueError("a lane A key parameter is 16 bytes")
    return hash_fields([b"BDLM_LANE_KEY_V2", bytes([LANE_A_TAG, int(key["row"])]), param,
                        bytes.fromhex(key["root"]), int(key["window"]).to_bytes(8, "little"),
                        int(key["era_start"]).to_bytes(8, "little")])


def lane_b_key_digest(key: dict) -> bytes:
    """A lane B LMS key (RFC 8554 encoding, 56 bytes) and the first slot it signs."""
    public_key = bytes.fromhex(key["public_key"])
    if len(public_key) != LMS_PUBLIC_KEY_LEN:
        raise ValueError("an LMS public key is 56 bytes")
    return hash_fields([b"BDLM_LANE_KEY_V2", bytes([LANE_B_TAG]), public_key,
                        int(key["era_start"]).to_bytes(8, "little")])


def key_digest(key: dict) -> bytes:
    """Any lane key: a standby key is of the other lane's family."""
    return lane_b_key_digest(key) if "public_key" in key else lane_a_key_digest(key)


def member_leaf(member: dict, export_key: bytes) -> bytes:
    weight = int(member["weight"])
    if weight <= 0:
        raise ValueError("a member's weight is positive")
    fields = [b"BDLM_LANE_MEMBER_V1", bytes.fromhex(member["id"]), weight.to_bytes(16, "little"),
              key_digest(member["key"])]
    if export_key:
        fields.append(export_key)
    for name in ("next", "standby"):
        if name in member:
            fields += [name.encode("ascii"), key_digest(member[name])]
    return hash_fields(fields)


def lane_b_signing_leaf(member: dict, height: int) -> int | None:
    """The LMS leaf a committee member signs a checkpoint at `height` with, if it holds one."""
    following = member.get("next")
    key = member["key"]
    if following is not None and height >= int(following["era_start"]):
        key = following
    tree = int.from_bytes(bytes.fromhex(key["public_key"])[:4], "big") - LMS_TYPE_BASE
    leaf = LANE_ROLES * (height - int(key["era_start"])) + FINALITY_ROLE
    return leaf if 0 <= leaf < 1 << (5 * tree) else None


def keyed_root(domain: bytes, pairs) -> bytes:
    """Keyed Merkle root: leaves in strictly increasing key order, an odd node moves up."""
    keys = [k for k, _ in pairs]
    if any(b <= a for a, b in zip(keys, keys[1:])):
        raise ValueError("keys are not strictly increasing")
    if not pairs:
        return hash_fields([domain, b"\x02"])
    level = [hash_fields([domain, b"\x00", k, v]) for k, v in pairs]
    while len(level) > 1:
        nxt = [hash_fields([domain, b"\x01", level[i], level[i + 1]])
               for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def lane_a_root(members: list[dict]) -> bytes:
    pairs = []
    for m in members:
        export = bytes.fromhex(m.get("export_key", ""))
        if export and len(export) != BLS_EXPORT_KEY_LEN:
            raise ValueError("a lane A export key is a 96-byte compressed G2 point")
        mid = bytes.fromhex(m["id"])
        pairs.append((mid, member_leaf(m, export)))
    return keyed_root(LANE_SET_DOMAIN, pairs)


def lane_b_root(members: list[dict]) -> bytes:
    return keyed_root(LANE_SET_DOMAIN,
                      [(bytes.fromhex(m["id"]), member_leaf(m, b"")) for m in members])


def subject_digest(s: dict) -> bytes:
    return hash_fields([
        b"BDLM_LDF_SUBJECT_V2",
        int(s["chain_id"]).to_bytes(8, "little"),
        int(s["height"]).to_bytes(8, "little"),
        bytes.fromhex(s["block_hash"]),
        bytes.fromhex(s["lock_hash"]),
        bytes.fromhex(s["state_root"]),
        bytes.fromhex(s["prev_certificate"]),
        bytes.fromhex(s["lane_a_root"]),
        bytes.fromhex(s["lane_b_root"]),
        int(s["policy_id"]).to_bytes(4, "little"),
    ])


def lane_b_message(s: dict) -> bytes:
    """What every lane B member signs with LMS."""
    return b"BDLM_LDF_ATTEST_V1" + bytes([LANE_B_TAG]) + subject_digest(s)


def bls_message(s: dict, epoch: int) -> bytes:
    """What the lane A BLS quorum signs: the checkpoint precommit preimage."""
    return (PRECOMMIT_DOMAIN + BLS_SCHEME + int(s["chain_id"]).to_bytes(8, "little")
            + int(epoch).to_bytes(8, "little") + int(s["height"]).to_bytes(8, "little")
            + s["block_hash"].lower().encode("ascii"))


def next_lane_set_root(lane_a: bytes, lane_b: bytes, seats: bytes) -> bytes:
    return hash_fields([b"BDLM_NEXT_LANE_SET_V1", lane_a, lane_b, seats])


def reaches_two_thirds(signed: int, total: int) -> bool:
    """Both seals use the same rule: at least two thirds of the lane's weight."""
    return total > 0 and 3 * signed >= 2 * total


def lane_a_bitmap_ok(bitmap: bytes, members: int) -> bool:
    """One bit per lane A member, low bit first; no bit beyond the last member."""
    if len(bitmap) != (members + 7) // 8:
        return False
    if members % 8 and bitmap and bitmap[-1] >> (members % 8):
        return False
    return True


def lane_b_order_ok(indices: list[int], members: int) -> bool:
    """Lane B signatures name member indices in strictly increasing order, in range."""
    nxt = 0
    for i in indices:
        if i < nxt or i >= members:
            return False
        nxt = i + 1
    return True

