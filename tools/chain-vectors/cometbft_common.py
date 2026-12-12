"""Shared CometBFT encodings: protobuf varints, the validator-set leaf and the
RFC-6962 Merkle tree used by `ValidatorSet.Hash()`.

Rules (cometbft: types/validator_set.go, types/validator.go, crypto/merkle):
  leaf       = protobuf SimpleValidator{pub_key: PublicKey{ed25519}, voting_power}
  leaf order = ValidatorsByVotingPower: power descending, then address ascending
  tree       = RFC-6962 (leaf 0x00 | data, inner 0x01 | left | right, split at
               the largest power of two strictly below n)
"""
import hashlib


def sha(data):
    return hashlib.sha256(data).digest()


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def leaf(pub_key, power):
    public_key = b"\x0a" + varint(len(pub_key)) + pub_key  # PublicKey.ed25519 = 1
    return b"\x0a" + varint(len(public_key)) + public_key + b"\x10" + varint(power)


def merkle(items):
    n = len(items)
    if n == 0:
        return sha(b"")
    if n == 1:
        return sha(b"\x00" + items[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return sha(b"\x01" + merkle(items[:k]) + merkle(items[k:]))


def chain_order(validators):
    return sorted(validators, key=lambda v: (-v["voting_power"], bytes.fromhex(v["address"])))


def validator_set_hash(validators):
    return merkle([leaf(bytes.fromhex(v["public_key"]), v["voting_power"]) for v in validators])
