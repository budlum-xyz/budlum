#!/usr/bin/env python3
"""Recompute every published number in docs/standards/vectors from the rules alone.

Standard library only: no node, no build, no third-party package.

    python3 docs/standards/check_vectors.py              # verify every vector file
    python3 docs/standards/check_vectors.py --self-test  # prove the check can fail

The self-test mutates one published value at a time and requires the mismatch to
be caught, because a checker that cannot fail is decoration.
"""

import copy
import itertools
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE / "vectors"

BPS_SCALE = 10_000
MIN_VALUE_SAFE_POW_CONFIRMATIONS = 6
REV_TAGS = {
    "ProbabilisticWork": 0,
    "DataAvailabilitySampled": 1,
    "DeterministicQuorum": 2,
    "CryptographicValidity": 3,
}
PARAMETERISED = {"ProbabilisticWork": 2**64 - 1, "DataAvailabilitySampled": 2**16 - 1}
QUANTUM_TAGS = {"Classical": 0, "Lattice": 1, "Hash": 2}
FLAGS = ("state_root", "tx_root", "event_root", "parent")
WIRE_LEN = 17


class VectorError(Exception):
    """A published value that does not follow from the rules."""


# ---------------------------------------------------------------------------
# Standard 1: assurance bundle
# ---------------------------------------------------------------------------


def encode(g):
    """The 17-byte canonical encoding of a guarantee object."""
    rev = g["reversibility"]
    kind, param = rev["kind"], rev["param"]
    if kind not in REV_TAGS:
        raise VectorError(f"unknown reversibility kind {kind!r}")
    if kind in PARAMETERISED:
        if not 0 <= param <= PARAMETERISED[kind]:
            raise VectorError(f"{kind} parameter {param} out of range")
    elif param != 0:
        raise VectorError(f"{kind} carries a non-zero parameter")
    bps = g["fault_tolerance_bps"]
    if not 0 <= bps <= BPS_SCALE:
        raise VectorError(f"fault tolerance {bps} out of range")
    out = bytes([REV_TAGS[kind]]) + param.to_bytes(8, "big")
    out += bytes([QUANTUM_TAGS[g["quantum_posture"]]])
    out += bytes(int(bool(g["attestation"][f])) for f in FLAGS)
    out += bytes([int(bool(g["slashable_backing"]))])
    out += bps.to_bytes(2, "big")
    return out


def decode(wire):
    """Decode a canonical encoding, raising VectorError on anything else."""
    if len(wire) != WIRE_LEN:
        raise VectorError(f"{len(wire)} bytes, not {WIRE_LEN}")
    names = {v: k for k, v in REV_TAGS.items()}
    if wire[0] not in names:
        raise VectorError(f"unknown reversibility tag {wire[0]}")
    kind = names[wire[0]]
    param = int.from_bytes(wire[1:9], "big")
    if kind in PARAMETERISED:
        if param > PARAMETERISED[kind]:
            raise VectorError(f"{kind} parameter {param} too wide")
    elif param != 0:
        raise VectorError(f"{kind} carries a non-zero parameter")
    qnames = {v: k for k, v in QUANTUM_TAGS.items()}
    if wire[9] not in qnames:
        raise VectorError(f"unknown quantum tag {wire[9]}")
    flags = []
    for at in range(10, 15):
        if wire[at] not in (0, 1):
            raise VectorError(f"flag byte {at} is {wire[at]}")
        flags.append(wire[at] == 1)
    bps = int.from_bytes(wire[15:17], "big")
    if bps > BPS_SCALE:
        raise VectorError(f"fault tolerance {bps} above the scale")
    return {
        "reversibility": {"kind": kind, "param": param},
        "quantum_posture": qnames[wire[9]],
        "attestation": dict(zip(FLAGS, flags[:4])),
        "slashable_backing": flags[4],
        "fault_tolerance_bps": bps,
    }


def meet(a, b):
    """The weakest-link lower bound of two guarantees."""
    ra, rb = a["reversibility"], b["reversibility"]
    if ra["kind"] == rb["kind"]:
        rev = {"kind": ra["kind"], "param": min(ra["param"], rb["param"])}
    else:
        rev = dict(ra if REV_TAGS[ra["kind"]] <= REV_TAGS[rb["kind"]] else rb)
    qa, qb = a["quantum_posture"], b["quantum_posture"]
    return {
        "reversibility": rev,
        "quantum_posture": qa if QUANTUM_TAGS[qa] <= QUANTUM_TAGS[qb] else qb,
        "attestation": {f: bool(a["attestation"][f] and b["attestation"][f]) for f in FLAGS},
        "slashable_backing": bool(a["slashable_backing"] and b["slashable_backing"]),
        "fault_tolerance_bps": min(a["fault_tolerance_bps"], b["fault_tolerance_bps"], BPS_SCALE),
    }


def admits_cross_domain_value(g):
    """Whether value may leave a domain with this guarantee."""
    bps = g["fault_tolerance_bps"]
    if not g["attestation"]["event_root"] or bps == 0 or bps > BPS_SCALE:
        return False
    if g["slashable_backing"]:
        return True
    kind = g["reversibility"]["kind"]
    if kind == "CryptographicValidity":
        return True
    if kind == "ProbabilisticWork":
        return g["reversibility"]["param"] >= MIN_VALUE_SAFE_POW_CONFIRMATIONS
    return False


def check_assurance_bundle(doc):
    if doc.get("standard") != 1 or doc.get("version") != 1:
        raise VectorError("not the version 1 assurance-bundle file")
    if doc["encoding"]["length"] != WIRE_LEN:
        raise VectorError("encoding length is not 17")
    if doc["encoding"]["reversibility_tags"] != REV_TAGS:
        raise VectorError("reversibility tags differ from the standard")
    if doc["encoding"]["quantum_tags"] != QUANTUM_TAGS:
        raise VectorError("quantum tags differ from the standard")
    if not doc["positive"] or not doc["negative"]:
        raise VectorError("a vector file needs positive and negative cases")
    checked = 0
    for case in doc["positive"]:
        cid, kind, inp, exp = case["id"], case["kind"], case["input"], case["expected"]
        if kind == "encode":
            result = inp
        elif kind == "meet":
            result = meet(inp["a"], inp["b"])
            if encode(result) != encode(meet(inp["b"], inp["a"])):
                raise VectorError(f"{cid}: meet is not commutative")
        elif kind == "fold":
            gs = inp["guarantees"]
            perms = list(itertools.permutations(gs))
            if len(perms) != exp["permutations"]:
                raise VectorError(f"{cid}: permutation count differs")
            wires = set()
            for perm in perms:
                acc = perm[0]
                for g in perm[1:]:
                    acc = meet(acc, g)
                wires.add(encode(acc))
            if len(wires) != 1:
                raise VectorError(f"{cid}: the fold depends on order")
            result = decode(wires.pop())
        else:
            raise VectorError(f"{cid}: unknown positive kind {kind!r}")
        wire = encode(result)
        if wire.hex() != exp["wire"]:
            raise VectorError(f"{cid}: wire {wire.hex()} != published {exp['wire']}")
        if encode(decode(bytes.fromhex(exp["wire"]))) != wire:
            raise VectorError(f"{cid}: the published wire does not round-trip")
        if admits_cross_domain_value(result) != exp["admits_cross_domain_value"]:
            raise VectorError(f"{cid}: admits_cross_domain_value differs")
        checked += 1
    for case in doc["negative"]:
        cid = case["id"]
        if not case.get("why_rejected"):
            raise VectorError(f"{cid}: a negative case carries no why_rejected")
        if case["kind"] != "decode":
            raise VectorError(f"{cid}: unknown negative kind {case['kind']!r}")
        try:
            decode(bytes.fromhex(case["wire"]))
        except VectorError:
            checked += 1
            continue
        raise VectorError(f"{cid}: a negative case decoded")
    return checked


CHECKERS = {"assurance-bundle-v1.json": check_assurance_bundle}


def check_all(docs):
    total = 0
    for name, doc in docs.items():
        if name not in CHECKERS:
            raise VectorError(f"{name}: no checker knows this vector file")
        total += CHECKERS[name](doc)
    return total


def load():
    docs = {}
    for path in sorted(VECTORS.glob("*.json")):
        docs[path.name] = json.loads(path.read_text(encoding="utf-8"))
    if set(docs) != set(CHECKERS):
        missing = sorted(set(CHECKERS) - set(docs))
        raise VectorError(f"vector files missing: {missing}")
    return docs


def mutations(docs):
    """Every single-value mutation the check must notice."""
    for name, doc in docs.items():
        for i, case in enumerate(doc["positive"]):
            flipped = copy.deepcopy(docs)
            wire = bytearray.fromhex(case["expected"]["wire"])
            wire[-1] ^= 1
            flipped[name]["positive"][i]["expected"]["wire"] = wire.hex()
            yield f"{case['id']}: wire", flipped
            flipped = copy.deepcopy(docs)
            exp = flipped[name]["positive"][i]["expected"]
            exp["admits_cross_domain_value"] = not exp["admits_cross_domain_value"]
            yield f"{case['id']}: admits", flipped
        good = doc["positive"][0]["expected"]["wire"]
        for i, case in enumerate(doc["negative"]):
            flipped = copy.deepcopy(docs)
            flipped[name]["negative"][i]["wire"] = good
            yield f"{case['id']}: wire made valid", flipped
            flipped = copy.deepcopy(docs)
            del flipped[name]["negative"][i]["why_rejected"]
            yield f"{case['id']}: reason removed", flipped


def self_test(docs):
    check_all(docs)
    caught = 0
    for label, mutated in mutations(docs):
        try:
            check_all(mutated)
        except VectorError:
            caught += 1
            continue
        raise VectorError(f"self-test: the mutation `{label}` was not caught")
    extra = copy.deepcopy(docs)
    extra["unknown-v1.json"] = {}
    try:
        check_all(extra)
    except VectorError:
        caught += 1
    else:
        raise VectorError("self-test: an unknown vector file was not refused")
    return caught


def main(argv):
    try:
        docs = load()
        if argv[1:] == ["--self-test"]:
            print(f"check_vectors self-test OK: {self_test(docs)} mutations caught")
        elif argv[1:]:
            print("usage: check_vectors.py [--self-test]", file=sys.stderr)
            return 2
        else:
            print(f"check_vectors OK: {check_all(docs)} cases recomputed from the rules")
    except VectorError as err:
        print(f"FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
