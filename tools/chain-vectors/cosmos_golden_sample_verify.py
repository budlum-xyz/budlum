#!/usr/bin/env python3
"""Verify a cosmoshub-4 golden sample independently of Budlum code.

Checks (no network, no secrets):
  1. every validator address = SHA256(public key)[:20]
  2. validators_hash = CometBFT ValidatorSet.Hash() in chain order
  3. every signature verifies with Ed25519 over the canonical precommit bytes
     (CanonicalVote, length prefixed)
  4. signed power >= 2T/3 + 1, and the margin

Usage: cosmos_golden_sample_verify.py SAMPLE.json [SAMPLE2.json ...]
Requires: python3 `cryptography`. Exit code 0: every sample passes.
"""
import json
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cometbft_common import chain_order, sha, validator_set_hash, varint


def canonical_precommit(fx, sec, nanos):
    block_hash, parts_hash = bytes.fromhex(fx["block_hash"]), bytes.fromhex(fx["parts_hash"])
    psh = b"\x08" + varint(fx["parts_total"]) + b"\x12" + varint(len(parts_hash)) + parts_hash
    bid = b"\x0a" + varint(len(block_hash)) + block_hash + b"\x12" + varint(len(psh)) + psh
    timestamp = (b"\x08" + varint(sec) if sec else b"") + (b"\x10" + varint(nanos) if nanos else b"")
    msg = b"\x08\x02" + b"\x11" + struct.pack("<q", fx["height"])
    if fx["round"]:
        msg += b"\x19" + struct.pack("<q", fx["round"])
    msg += b"\x22" + varint(len(bid)) + bid + b"\x2a" + varint(len(timestamp)) + timestamp
    msg += b"\x32" + varint(len(fx["chain_id"])) + fx["chain_id"].encode()
    return varint(len(msg)) + msg


def check(path):
    with open(path, encoding="utf-8") as f:
        fx = json.load(f)
    vals = fx["validators"]
    ok = True
    for v in vals:
        if sha(bytes.fromhex(v["public_key"]))[:20].hex() != v["address"]:
            ok = False
            print("  address != SHA256(key)[:20]:", v["address"])
    root_ok = validator_set_hash(chain_order(vals)).hex() == fx["validators_hash"]
    by_addr = {v["address"]: v for v in vals}
    good = 0
    for s in fx["signatures"]:
        v = by_addr[s["validator_address"]]
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(v["public_key"])).verify(
                bytes.fromhex(s["signature"]),
                canonical_precommit(fx, s["timestamp_seconds"], s["timestamp_nanos"]),
            )
            good += 1
        except InvalidSignature:
            ok = False
    # A validator, and its power, counts once however often it signs or is named.
    signers = [s["validator_address"] for s in fx["signatures"]]
    if len(set(signers)) != len(signers) or len(by_addr) != len(vals):
        ok = False
        print("  a validator is named twice")
    total = sum(v["voting_power"] for v in vals)
    signed = sum(by_addr[s["validator_address"]]["voting_power"] for s in fx["signatures"])
    required = total * 2 // 3 + 1
    quorum_ok = signed >= required
    print(f"{path.split('/')[-1]}: height {fx['height']} validators {len(vals)} signatures {len(fx['signatures'])} "
          f"| set root {'EQUAL' if root_ok else 'DIFFERENT'} | verified {good}/{len(fx['signatures'])} "
          f"| signed {signed}/{total} threshold {required} margin {signed - required} ({100 * signed / total:.4f}%)")
    return ok and root_ok and quorum_ok and good == len(fx["signatures"])


if __name__ == "__main__":
    results = [check(p) for p in sys.argv[1:]]
    sys.exit(0 if results and all(results) else 1)
