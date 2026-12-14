#!/usr/bin/env python3
"""Measure whether real NEAR mainnet approvals verify under NEAR's own approval
message or under the Budlum `near_doomslug` adapter digest.

Fetches a fresh light-client block from rpc.mainnet.near.org (read only, no
secrets), then checks up to 40 approvals two ways:
  * NEAR's message: borsh(ApprovalInner::Endorsement(next_hash)) ++ (height + 2)
  * the adapter digest (`near_approval_sign_bytes`), under five network labels
The expected outcome is "NEAR: all, adapter: none": the adapter is a family
model, not a wire-compatible light client.
Requires: python3 `cryptography`.
"""
import hashlib
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from near_light_client_reference import b58d, block_hash, rpc, sha, u64


def candidate_keys(lcb):
    keys = {}
    vals = rpc("validators", [None])
    for v in vals.get("current_validators", []) + vals.get("next_validators", []):
        keys[v["public_key"]] = int(v["stake"])
    for v in lcb.get("next_bps") or []:
        vv = v.get("validator_stake_struct_version_v1") or v
        keys[vv["public_key"]] = int(vv["stake"])
    return list(keys)


def verify_any(msg, sig_b58, pubs):
    sig = b58d(sig_b58.split(":", 1)[1])
    for pk in pubs:
        try:
            Ed25519PublicKey.from_public_bytes(b58d(pk.split(":", 1)[1])).verify(sig, msg)
            return pk
        except (InvalidSignature, ValueError):
            continue
    return None


def hash_fields(fields):
    h = hashlib.sha256()
    for f in fields:
        h.update(struct.pack("<Q", len(f)))
        h.update(f)
    return h.digest()


def adapter_digest(network, epoch_id, parent_hash, parent_height, target):
    return hash_fields([b"bud-near-ds-approval-v1", network.encode(), epoch_id, b"\x00",
                        parent_hash, u64(parent_height), u64(target)])


def main():
    fin = rpc("block", {"finality": "final"})
    old = rpc("block", {"block_id": fin["header"]["height"] - 300})
    lcb = rpc("next_light_client_block", {"last_block_hash": old["header"]["hash"]})
    il = lcb["inner_lite"]
    cur = block_hash(il, lcb["inner_rest_hash"], lcb["prev_block_hash"])
    nxt = sha(b58d(lcb["next_block_inner_hash"]) + cur)
    near_msg = b"\x00" + nxt + u64(int(il["height"]) + 2)
    pubs = candidate_keys(lcb)
    epoch_id = b58d(il["epoch_id"])
    sigs = [a for a in lcb["approvals_after_next"] if a][:40]
    ok_near = ok_adapter = 0
    for sig in sigs:
        if verify_any(near_msg, sig, pubs):
            ok_near += 1
        for net in ("near-mainnet", "mainnet", "near", "near-doomslug-v1", "NEAR"):
            d = adapter_digest(net, epoch_id, nxt, int(il["height"]) + 1, int(il["height"]) + 2)
            if verify_any(d, sig, pubs):
                ok_adapter += 1
    print(f"height {il['height']}: approvals checked {len(sigs)}, candidate keys {len(pubs)}")
    print(f"  verified under NEAR's approval message: {ok_near}")
    print(f"  verified under the adapter digest (5 labels tried): {ok_adapter}")


if __name__ == "__main__":
    main()
