"""Emit the Budlum open-standard test vectors from the independent reference implementation.

Run:  python3 emit_vectors.py <budlum-repo-root>

The output is byte-deterministic: sorted keys, fixed separators, no timestamps. A
generated file that is not reproducible cannot be pinned by a test, and a vector file
whose digests move when nobody changed the spec is worse than no vector file at all.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

import budlum_spec as spec

B32 = lambda i: f"{i:064x}"  # noqa: E731  (deterministic 32-byte filler)
VERDICT_EST = {"kind": "Established"}

# ---------------------------------------------------------------- solidity ABI --
#
# The read surface of standard 4 is a set of function signatures. A vector file that only
# publishes `keccak256(signature)` hex strings asks the reader to trust whoever typed them,
# so nothing here is typed by hand: the signature text, the file and the line are read out of
# the repo's own .sol sources, and the selector is the hash of the canonical form derived from
# that declaration. A struct parameter is expanded into the parenthesised list of its member
# types, without a name in front: the word `tuple` belongs to the JSON ABI, never to the
# text a selector hashes.

SURFACE_FILES = ("contracts/external-domain/BudlumFinalityVerifier.sol",
                 "contracts/object-layer/BudlumFinalityVerifier.sol",
                 "contracts/lib/BudlumLaneSet.sol")
SURFACE_NAMES = ("rootAtHeight", "heightFinal", "latestFinalHeight", "finalityModeAtHeight",
                 "isFinalizedHeader", "submit", "rotate")

_WIDTHS = "|".join(str(width) for width in range(8, 257, 8))
_PRIMITIVE = re.compile(rf"^(?:u?int({_WIDTHS})|bytes(?:[1-9]|[12][0-9]|3[0-2])?|bool|address)$")
_DECL = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
_STRUCT = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*\{([^}]*)\}")


def _struct_members(text: str) -> dict:
    """Every `struct X { T a; ... }` in a source file, as an ordered list of member types."""
    out = {}
    for name, body in _STRUCT.findall(text):
        members = []
        for line in body.splitlines():
            line = line.strip().rstrip(";").strip()
            if line and not line.startswith("//"):
                members.append(line.split()[0])
        out[name] = members
    return out


def _canonical_type(token: str, structs: dict) -> str:
    """Canonical ABI type of one declaration fragment, e.g. `Attestation calldata a`."""
    base = token.strip().split()[0] if token.strip() else token.strip()
    array = ""
    while base.endswith("]"):
        open_bracket = base.rindex("[")
        array = base[open_bracket:] + array
        base = base[:open_bracket]
    base = base.strip().split(".")[-1]
    if _PRIMITIVE.match(base):
        return base + array
    if base in structs:
        inner = ",".join(_canonical_type(t, structs) for t in structs[base])
        return f"({inner})" + array
    raise ValueError(f"unresolvable solidity parameter type {token!r}")


def _canonical_signature(params: str, structs: dict) -> str:
    types = []
    for chunk in params.split(","):
        chunk = chunk.strip()
        if chunk:
            types.append(_canonical_type(chunk, structs))
    return ",".join(types)


def solidity_block(root: pathlib.Path) -> dict:
    """Derive the published selector table by reading the contract sources themselves."""
    texts, structs = {}, {}
    for rel in SURFACE_FILES:
        path = root / rel
        if not path.is_file():
            raise SystemExit(f"{rel}: the read surface of this standard is not in this tree, "
                             f"so its selectors cannot be derived; pass the budlum repo root")
        texts[rel] = path.read_text(encoding="utf-8")
        structs.update(_struct_members(texts[rel]))
    declarations, selectors = [], {}
    for rel, text in texts.items():
        for number, line in enumerate(text.splitlines(), start=1):
            match = _DECL.search(line)
            if not match or match.group(1) not in SURFACE_NAMES:
                continue
            name, params = match.group(1), match.group(2)
            signature = f"{name}({_canonical_signature(params, structs)})"
            selector = "0x" + spec.keccak256(signature.encode("ascii")).hex()[:8]
            declarations.append({"canonical_signature": signature,
                                 "declaration": line.strip(), "file": rel, "line": number,
                                 "selector": selector})
            previous = selectors.get(name)
            if previous is not None and previous != selector:
                raise SystemExit(f"{name}: declared twice with two canonical forms "
                                 f"({previous} vs {selector}); a call through one interface "
                                 f"would revert on the other")
            selectors[name] = selector
    missing = sorted(set(SURFACE_NAMES) - set(selectors))
    if missing:
        raise SystemExit(f"not declared in the scanned sources: {', '.join(missing)}")
    return {"note": "selectors are derived from these declarations, not transcribed; a struct "
                    "parameter appears in canonical form as the tuple of its member types, so "
                    "reordering `LdfProof`'s fields changes `submit`'s selector and every "
                    "caller's ABI",
            "declared_selector": selectors,
            "declarations": sorted(declarations, key=lambda d: (d["file"], d["line"])),
            "source_files": list(SURFACE_FILES)}


def row(domain_id: int, *, checkpoint: int = 77, height: int | None = None,
        verdict: dict | None = None, guarantee: dict | None = None,
        adapter_id: str = "tendermint-ibc", bond: int = 1_000_000, binds: int = 0x0F,
        group: int | None = None) -> dict:
    return {
        "domain_id": domain_id,
        "height": checkpoint * 10 if height is None else height,
        "checkpoint_height": checkpoint,
        "state_root": B32(0xAA00 + domain_id),
        "adapter_id": adapter_id,
        "adapter_version": 3,
        "finality_proof_hash": B32(0xBB00 + domain_id),
        "guarantee_backing_hash": B32(0xCC00 + domain_id),
        "bond_atoms": bond,
        "binds": binds,
        "independence_group_id": group,
        "guarantee": guarantee or {
            "reversibility": {"kind": "DeterministicQuorum"},
            "quantum_posture": "Classical",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": True,
            "fault_tolerance_bps": 3333,
        },
        "verdict": verdict or VERDICT_EST,
    }


def dump(path: pathlib.Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path} ({path.stat().st_size} bytes)")


def cert_vectors() -> dict:
    cases = {
        "single_established_row": [row(1)],
        "odd_tail_of_three_rows": [row(1), row(2), row(3)],
        "two_rows": [row(1), row(2)],
        "eight_rows_full_levels": [row(i) for i in range(1, 9)],
        "five_rows_three_buckets": [
            row(1, group=0x0A0B0C0D), row(4, group=0x0A0B0C0D),
            row(7, verdict={"kind": "Pending", "reason": "EvidenceMissing"}, binds=0),
            row(9, verdict={"kind": "Pending", "reason": "BondUnverified"}),
            row(12, verdict={"kind": "Refuted", "code": 4001}),
        ],
        "sixteen_rows_unsorted_input": [row(i) for i in (11, 3, 14, 1, 9, 2, 16, 5,
                                                          12, 7, 4, 15, 8, 13, 6, 10)],
        "one_established_two_refuted": [
            row(3),
            row(1, verdict={"kind": "Refuted", "code": 1}),
            row(2, verdict={"kind": "Refuted", "code": 70}),
        ],
    }
    positive = []
    for name, rows in cases.items():
        cert = spec.certificate_digest(rows)
        proofs = [spec.build_proof(rows, r["domain_id"]) for r in rows]
        positive.append({
            "name": name,
            "input": {"rows": rows},
            "expected": {
                "checkpoint_height": cert["checkpoint_height"],
                "counts": cert["counts"],
                "roots": cert["roots"],
                "certificate_digest": cert["certificate_digest"],
                "row_digests": {str(k): v for k, v in cert["row_digests"].items()},
                "folded_guarantee": cert["folded_guarantee"],
            },
            "inclusion_proofs": [{k: v for k, v in p.items()} for p in proofs],
        })

    # Negative cases: a mutation of a real, otherwise-valid certificate. Each one is the
    # forgery a specific rule in the document exists to stop.
    base = cases["odd_tail_of_three_rows"]
    cert = spec.certificate_digest(base)
    proof0 = spec.build_proof(base, base[0]["domain_id"])
    pending_only = [row(1, verdict={"kind": "Pending", "reason": "RuleNotSatisfied"})]
    pending_proof = spec.build_proof(pending_only, 1)
    eight5 = spec.build_proof(cases["eight_rows_full_levels"], 5)
    negatives = [
        {
            "name": "forged_fourth_leaf_on_three_row_bucket",
            "why_rejected": "leaf_count is claimed as 4 while the bucket has 3 rows; the "
                            "duplicated odd tail must not read as a distinct position",
            "proof": {**proof0, "leaf_count": 4,
                      "siblings": proof0["siblings"] + [proof0["siblings"][0]]},
        },
        {
            "name": "pending_row_presented_as_established",
            "why_rejected": "the bucket field must match the row's verdict",
            "proof": {**pending_proof, "bucket": "Established",
                      "expected_bucket_root": cert["roots"]["Established"]},
        },
        {
            "name": "leaf_index_out_of_range",
            "why_rejected": "leaf_index >= leaf_count is a fabricated position",
            "proof": {**proof0, "leaf_index": 3},
        },
        {
            "name": "truncated_sibling_path",
            "why_rejected": "the sibling count must equal depth(leaf_count); a short path "
                            "would otherwise be reinterpreted as a shallower tree",
            "proof": {**eight5, "siblings": eight5["siblings"][:2]},
        },
        {
            "name": "siblings_reused_across_levels",
            "why_rejected": "a path where the same digest is repeated off the odd tail is "
                            "the self-pairing smuggled into a full level",
            "proof": {**eight5,
                      "siblings": [eight5["siblings"][0]] * len(eight5["siblings"])},
        },
        {
            "name": "wrong_bucket_root_target",
            "why_rejected": "opening against the Pending root must not establish a row from "
                            "the Established bucket",
            "proof": {**proof0, "expected_bucket_root": cert["roots"]["Pending"]},
        },
        {
            "name": "established_row_claiming_a_binding_it_did_not_compute",
            "why_rejected": "binds is what the proof computed; the attestation may not claim "
                            "more than it",
            "rows": [row(1, binds=0x0B)],
            "expect": "compose_rejects",
        },
        {
            "name": "established_row_without_event_attestation",
            "why_rejected": "an Established row must bind all four commitments",
            "rows": [row(1, guarantee={
                "reversibility": {"kind": "DeterministicQuorum"},
                "quantum_posture": "Classical",
                "attestation": {"state_root": True, "tx_root": True, "event_root": False,
                                "parent": True},
                "slashable_backing": True, "fault_tolerance_bps": 3333})],
            "expect": "compose_rejects",
        },
        {
            "name": "established_row_with_zero_fault_tolerance",
            "why_rejected": "0 bps means the domain grants no safety; it may not be certified",
            "rows": [row(1, guarantee={
                "reversibility": {"kind": "CryptographicValidity"},
                "quantum_posture": "Hash",
                "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                                "parent": True},
                "slashable_backing": False, "fault_tolerance_bps": 0})],
            "expect": "compose_rejects",
        },
        {
            "name": "conflicting_checkpoint_heights",
            "why_rejected": "one certificate cannot seal two checkpoints",
            "rows": [row(1, checkpoint=77), row(2, checkpoint=78)],
            "expect": "compose_rejects",
        },
        {
            "name": "duplicate_domain_id",
            "why_rejected": "two rows for one domain means two final heights",
            "rows": [row(1), row(1, height=999)],
            "expect": "compose_rejects",
        },
        {
            "name": "empty_row_set",
            "why_rejected": "an empty certificate proves nothing",
            "rows": [],
            "expect": "compose_rejects",
        },
    ]
    return {
        "domain_tag": spec.TAG_CERT.decode(),
        "encoding": {
            "hash": "keccak256-legacy-pad-0x01",
            "integers": "big-endian",
            "tree": "binary, odd tail pairs with itself at the last node of an odd level",
        },
        "known_answers": {
            "keccak256(empty)": spec.keccak256(b"").hex(),
            "keccak256(0x616263)": spec.keccak256(b"abc").hex(),
            "sha3_256(empty)_MUST_NOT_BE_USED": __import__("hashlib").sha3_256(b"").hexdigest(),
        },
        "limits": {
            # Published as data, not prose, because a limit nobody can read from the file is a
            # limit nobody can test. The 4096-row boundary is checked by the reference checker
            # with a synthetic sweep instead of a megabyte of published rows.
            "max_certificate_domains": spec.MAX_CERTIFICATE_DOMAINS,
            "bps_scale": spec.BPS_SCALE,
            "min_value_safe_pow_confirmations": spec.MIN_VALUE_SAFE_POW_CONFIRMATIONS,
        },
        "tags": {
            "row": spec.TAG_ROW.decode(), "leaf": spec.TAG_LEAF.decode(),
            "node": spec.TAG_NODE.decode(), "empty_bucket": spec.TAG_EMPTY.decode(),
        },
        "positive": positive,
        "negative": negatives,
    }


def bundle_vectors() -> dict:
    a = {"reversibility": {"kind": "ProbabilisticWork", "param": 9}, "quantum_posture": "Hash",
         "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                         "parent": True},
         "slashable_backing": True, "fault_tolerance_bps": 4999}
    b = {"reversibility": {"kind": "DeterministicQuorum"}, "quantum_posture": "Classical",
         "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                         "parent": False},
         "slashable_backing": False, "fault_tolerance_bps": 3333}
    meets = [
        ("pow9_and_bft3333", a, b),
        ("self_is_idempotent", a, a),
        ("commutative", b, a),
        ("da_samples_min",
         {"reversibility": {"kind": "DataAvailabilitySampled", "param": 8},
          "quantum_posture": "Classical",
          "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                          "parent": True},
          "slashable_backing": True, "fault_tolerance_bps": 10000},
         {"reversibility": {"kind": "DataAvailabilitySampled", "param": 5},
          "quantum_posture": "Classical",
          "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                          "parent": True},
          "slashable_backing": True, "fault_tolerance_bps": 6666}),
        ("stark_only_no_stake",
         {"reversibility": {"kind": "CryptographicValidity"}, "quantum_posture": "Hash",
          "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                          "parent": True},
          "slashable_backing": False, "fault_tolerance_bps": 9999},
         {"reversibility": {"kind": "CryptographicValidity"}, "quantum_posture": "Hash",
          "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                          "parent": True},
          "slashable_backing": False, "fault_tolerance_bps": 9999}),
    ]
    value_gate = [
        ("deep_pow_without_stake_allows", {
            "reversibility": {"kind": "ProbabilisticWork", "param": 6},
            "quantum_posture": "Classical",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": False, "fault_tolerance_bps": 4999}, True),
        ("shallow_pow_without_stake_blocks", {
            "reversibility": {"kind": "ProbabilisticWork", "param": 5},
            "quantum_posture": "Classical",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": False, "fault_tolerance_bps": 4999}, False),
        ("deterministic_quorum_alone_blocks", {
            "reversibility": {"kind": "DeterministicQuorum"}, "quantum_posture": "Classical",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": False, "fault_tolerance_bps": 3333}, False),
        ("deterministic_quorum_with_stake_allows", {
            "reversibility": {"kind": "DeterministicQuorum"}, "quantum_posture": "Classical",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": True, "fault_tolerance_bps": 3333}, True),
        ("unauthenticated_events_block", {
            "reversibility": {"kind": "CryptographicValidity"}, "quantum_posture": "Hash",
            "attestation": {"state_root": True, "tx_root": True, "event_root": False,
                            "parent": True},
            "slashable_backing": True, "fault_tolerance_bps": 9999}, False),
        ("zero_bps_blocks", {
            "reversibility": {"kind": "CryptographicValidity"}, "quantum_posture": "Hash",
            "attestation": {"state_root": True, "tx_root": True, "event_root": True,
                            "parent": True},
            "slashable_backing": True, "fault_tolerance_bps": 0}, False),
    ]
    return {
        "domain_tag": "BDLM_ASSURANCE_BUNDLE_V1",
        "encoding": {"length_bytes": 17, "integers": "big-endian",
                     "field_order": ["reversibility_tag", "reversibility_param",
                                     "quantum_tag", "attestation", "slashable_backing",
                                     "fault_tolerance_bps"]},
        "wire": [{"name": n, "input": g, "expected": {"hex": spec.bundle_bytes(g).hex()}}
                 for n, g in [("pow9_hash_all_binds", a), ("bft_classical_partial", b)]
                 + [(n, x) for n, x, _ in value_gate]],
        "meet": [{"name": n, "a": x, "b": y, "expected": spec.bundle_meet(x, y)}
                 for n, x, y in meets],
        "admits_cross_domain_value": [{"name": n, "input": g, "expected": exp}
                                      for n, g, exp in value_gate],
    }


def h(i: int) -> str:
    return f"{i:064x}"


def dual_seal_vectors(root: pathlib.Path) -> dict:
    # The rows a public network signs with: a slot is one height, a lane A tree and an LMS
    # tree hold 2^20 leaves, so an era is 2^19 slots.
    era = 1 << 19

    def budl(i: int, start: int) -> dict:
        return {"row": 2, "param": f"{i:032x}", "root": h(0x1000 + i), "window": 1,
                "era_start": start}

    def lms(i: int, start: int) -> dict:
        return {"public_key": "00000008" + "00000004" + f"{i:02x}" * 48, "era_start": start}

    lane_a = [
        {"id": h(0xA1), "weight": 40, "export_key": "a1" * 96, "key": budl(0xA1, 0),
         "next": budl(0xA4, era - 64), "standby": lms(0xA5, 0)},
        {"id": h(0xA2), "weight": 35, "export_key": "a2" * 96, "key": budl(0xA2, 0)},
        {"id": h(0xA3), "weight": 25, "export_key": "", "key": budl(0xA3, 128),
         "standby": lms(0xA6, 128)},
    ]
    lane_b = [
        {"id": h(0xB1), "weight": 10, "key": lms(0xB1, 0), "next": lms(0xB4, era)},
        {"id": h(0xB2), "weight": 10, "key": lms(0xB2, 512), "standby": budl(0xB5, 512)},
        {"id": h(0xB3), "weight": 10, "key": lms(0xB3, 0), "next": lms(0xB6, era),
         "standby": budl(0xB7, 0)},
    ]
    root_a = spec.lane_a_root(lane_a).hex()
    root_b = spec.lane_b_root(lane_b).hex()
    subject = {
        "chain_id": 45262, "height": 640, "block_hash": h(0x5B), "lock_hash": h(0x5C),
        "state_root": h(0x5D), "prev_certificate": h(0x5E), "lane_a_root": root_a,
        "lane_b_root": root_b, "policy_id": 1,
    }
    epoch = 10
    seats = h(0x5EA7)
    one_more = lane_a + [{"id": h(0xA4), "weight": 1, "export_key": "", "key": budl(0xA7, 0)}]
    heavier = [dict(m) for m in lane_b]
    heavier[0]["weight"] = 11
    other_era = [dict(m) for m in lane_b]
    other_era[0]["key"] = lms(0xB1, 1)
    without_next = [dict(m) for m in lane_b]
    del without_next[0]["next"]
    without_standby = [dict(m) for m in lane_a]
    del without_standby[2]["standby"]
    other_chain = {**subject, "chain_id": 45261}
    return {
        "hash": "SHA-256 over fields, each prefixed by its u64 little-endian length; "
                "integers inside fields are little-endian",
        "solidity": solidity_block(root),
        "input": {"lane_a": lane_a, "lane_b": lane_b, "subject": subject, "epoch": epoch,
                  "seats_root": seats},
        "expected": {
            "lane_a_key_digests": [spec.lane_a_key_digest(m["key"]).hex() for m in lane_a],
            "lane_b_key_digests": [spec.lane_b_key_digest(m["key"]).hex() for m in lane_b],
            "lane_a_root": root_a,
            "lane_b_root": root_b,
            "empty_lane_root": spec.keyed_root(spec.LANE_SET_DOMAIN, []).hex(),
            "subject_digest": spec.subject_digest(subject).hex(),
            "lane_b_message": spec.lane_b_message(subject).hex(),
            "bls_message": spec.bls_message(subject, epoch).hex(),
            "next_lane_set_root": spec.next_lane_set_root(
                bytes.fromhex(root_a), bytes.fromhex(root_b), bytes.fromhex(seats)).hex(),
        },
        # `leaf` is null where the member holds no key for the slot: it cannot sign there.
        "lane_b_leaves": [
            {"name": name, "member": member, "height": height,
             "leaf": spec.lane_b_signing_leaf(lane_b[member], height)}
            for name, member, height in (
                ("the_first_slot_of_a_key", 0, 0), ("a_slot_inside_the_era", 0, 640),
                ("the_last_slot_of_the_era", 0, era - 1), ("the_next_key_takes_over", 0, era),
                ("past_both_eras", 0, 2 * era), ("before_the_first_era", 1, 511),
                ("an_era_that_starts_later", 1, 640), ("past_the_era_without_a_next", 1, era + 512))
        ],
        "quorum": [
            {"name": "lane_a_two_of_three_by_weight", "signed": 75, "total": 100,
             "expected": True},
            {"name": "lane_a_exactly_two_thirds", "signed": 2, "total": 3, "expected": True},
            {"name": "lane_b_one_short", "signed": 19, "total": 30, "expected": False},
            {"name": "lane_b_two_of_three", "signed": 20, "total": 30, "expected": True},
            {"name": "empty_lane", "signed": 0, "total": 0, "expected": False},
        ],
        "negative": [
            {"name": "a_new_member_moves_the_lane_a_root",
             "why_rejected": "a proof naming a member the trusted root does not commit fails "
                             "the set-root check",
             "a": root_a, "b": spec.lane_a_root(one_more).hex()},
            {"name": "a_weight_change_moves_the_lane_b_root",
             "why_rejected": "weights are committed: a lane cannot be re-weighted to manufacture "
                             "a quorum",
             "a": root_b, "b": spec.lane_b_root(heavier).hex()},
            {"name": "the_era_start_moves_the_lane_b_root",
             "why_rejected": "the slot leaf 0 signs is committed: a signature of an earlier era "
                             "cannot be presented as one of this era",
             "a": root_b, "b": spec.lane_b_root(other_era).hex()},
            {"name": "a_next_key_moves_the_lane_b_root",
             "why_rejected": "the key a member signs with after its era is committed, never "
                             "supplied by the proof alone",
             "a": root_b, "b": spec.lane_b_root(without_next).hex()},
            {"name": "a_standby_key_moves_the_lane_a_root",
             "why_rejected": "a standby key is committed with its member",
             "a": root_a, "b": spec.lane_a_root(without_standby).hex()},
            {"name": "the_chain_id_moves_both_seals",
             "why_rejected": "a seal produced on one chain does not verify on another",
             "a": [spec.subject_digest(subject).hex(), spec.bls_message(subject, epoch).hex()],
             "b": [spec.subject_digest(other_chain).hex(),
                   spec.bls_message(other_chain, epoch).hex()]},
            {"name": "the_epoch_moves_only_the_bls_seal",
             "why_rejected": "lane A signs per epoch; lane B signs the subject, which does not "
                             "carry the epoch",
             "a": spec.bls_message(subject, epoch).hex(),
             "b": spec.bls_message(subject, epoch + 1).hex()},
            {"name": "unordered_lane_members_are_refused",
             "why_rejected": "members are committed in strictly increasing id order",
             "lane": "a", "members": [lane_a[1], lane_a[0]], "expect": "refused"},
            {"name": "a_short_export_key_is_refused",
             "why_rejected": "a lane A export key is a 96-byte compressed G2 point",
             "lane": "a", "members": [{**lane_a[0], "export_key": "a1" * 48}],
             "expect": "refused"},
            {"name": "a_short_lms_key_is_refused",
             "why_rejected": "an RFC 8554 LMS public key is 56 bytes",
             "lane": "b", "members": [{**lane_b[0], "key": {**lane_b[0]["key"],
                                                                "public_key": "b1" * 32}}],
             "expect": "refused"},
            {"name": "a_bitmap_bit_past_the_last_member_is_refused",
             "why_rejected": "a bit with no member behind it is not a signer",
             "bitmap": "0b", "members": 3, "expect": "refused"},
            {"name": "a_short_bitmap_is_refused",
             "why_rejected": "one bit per lane A member",
             "bitmap": "", "members": 3, "expect": "refused"},
            {"name": "a_repeated_lane_b_signer_is_refused",
             "why_rejected": "one member counts once: indices strictly increase",
             "indices": [0, 0, 1], "members": 3, "expect": "refused"},
            {"name": "an_out_of_range_lane_b_signer_is_refused",
             "why_rejected": "an index names a committed member",
             "indices": [0, 3], "members": 3, "expect": "refused"},
        ],
        "accepted": [
            {"name": "a_full_bitmap", "bitmap": "07", "members": 3},
            {"name": "increasing_lane_b_signers", "indices": [0, 2], "members": 3},
        ],
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    out = root / "docs" / "standards" / "vectors"
    dump(out / "finality-certificate-v1.json", cert_vectors())
    dump(out / "assurance-bundle-v1.json", bundle_vectors())
    dump(out / "dual-seal-v2.json", dual_seal_vectors(root))
    return 0


if __name__ == "__main__":
    sys.exit(main())
