#!/usr/bin/env python3
"""Independent wire-compatible reference verifier for a NEAR light-client block.

Checks a `next_light_client_block` response under NEAR's own rules: borsh
layout, SHA-256 block hash, ed25519 approvals, more than 2/3 of block-producer
stake. The production `near_doomslug` adapter is a family model (see
near_wire_compat_measure.py); this script is the independent implementation a
future wire-compatible Rust verifier is checked against.

Usage:
  near_light_client_reference.py --vector tests/vectors/near/near-mainnet-226974331.json
      offline: re-verify a stored vector
  near_light_client_reference.py [--json OUT.json]
      online: fetch a fresh block from rpc.mainnet.near.org and verify it
Requires: python3 `cryptography` (ed25519). No secrets.
"""
import hashlib
import json
import struct
import sys
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RPC = "https://rpc.mainnet.near.org"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58d(s):
    n = 0
    for ch in s:
        n = n * 58 + ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": "x", "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=40) as r:
        d = json.load(r)
    if "error" in d:
        raise SystemExit(f"{method}: {d['error']}")
    return d["result"]


def sha(b):
    return hashlib.sha256(b).digest()


def u64(x):
    return struct.pack("<Q", int(x))


def block_hash(il, inner_rest_hash, prev_hash):
    inner_lite = (u64(il["height"]) + b58d(il["epoch_id"]) + b58d(il["next_epoch_id"])
                  + b58d(il["prev_state_root"]) + b58d(il["outcome_root"])
                  + u64(il["timestamp_nanosec"]) + b58d(il["next_bp_hash"])
                  + b58d(il["block_merkle_root"]))
    return sha(sha(sha(inner_lite) + b58d(inner_rest_hash)) + b58d(prev_hash))


def verify(lcb, producers):
    """Return (ok, signed_stake, total_stake, signatures, error)."""
    il = lcb["inner_lite"]
    cur = block_hash(il, lcb["inner_rest_hash"], lcb["prev_block_hash"])
    nxt = sha(b58d(lcb["next_block_inner_hash"]) + cur)
    # borsh(ApprovalInner::Endorsement(next_hash)) ++ target_height
    msg = b"\x00" + nxt + u64(int(il["height"]) + 2)
    appr = lcb["approvals_after_next"]
    if len(appr) > len(producers):
        return (False, 0, 0, 0, "more approvals than producers")
    # approvals_after_next is aligned with the epoch's block producers (same
    # order, same length): the first len(appr) validators hold block-producer
    # seats; the rest produce chunks only.
    producers = producers[:len(appr)]
    total = sum(p["stake"] for p in producers)
    signed = 0
    n = 0
    for i, a in enumerate(appr):
        if not a:
            continue
        pk = Ed25519PublicKey.from_public_bytes(b58d(producers[i]["public_key"].split(":", 1)[1]))
        try:
            pk.verify(b58d(a.split(":", 1)[1]), msg)
        except InvalidSignature:
            return (False, signed, total, n, f"signature {i} does not verify")
        signed += producers[i]["stake"]
        n += 1
    return (signed * 3 > total * 2, signed, total, n, None)


def report(lcb, producers):
    ok, signed, total, n, err = verify(lcb, producers)
    print("height:", lcb["inner_lite"]["height"], "| producer seats:",
          len(lcb["approvals_after_next"]), "| approvals:", n)
    print("signed/total stake:", f"{signed / total:.4f}" if total else "n/a",
          "| > 2/3:", ok, "| error:", err)
    return ok


def main(argv):
    if "--vector" in argv:
        fx = json.load(open(argv[argv.index("--vector") + 1], encoding="utf-8"))
        ok = report(fx["light_client_block"], fx["producers"])
        return 0 if ok == fx["expected_ok"] else 1
    fin = rpc("block", {"finality": "final"})
    old = rpc("block", {"block_id": fin["header"]["height"] - 300})
    lcb = rpc("next_light_client_block", {"last_block_hash": old["header"]["hash"]})
    vals = rpc("validators", [None])
    producers = [{"account_id": v["account_id"], "public_key": v["public_key"],
                  "stake": int(v["stake"])} for v in vals["current_validators"]]
    ok = report(lcb, producers)
    if "--json" in argv:
        path = argv[argv.index("--json") + 1]
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"light_client_block": lcb, "producers": producers, "expected_ok": ok}, f, indent=1)
        print("written:", path)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
