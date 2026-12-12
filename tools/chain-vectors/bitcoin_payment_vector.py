#!/usr/bin/env python3
"""Offline Bitcoin known-answer fixture checker (NOT a light client).

Hashes an already stripped transaction serialization. Does not parse payments,
validate scripts, select a tip or establish confirmation depth. Both the anchor
and its interpretation must come from outside the fixture. Refuses ambiguous
same-child branches rather than supporting every odd-width Bitcoin tree.

Usage: bitcoin_payment_vector.py VECTOR.json BLOCK_ID
  BLOCK_ID is the display-order block hash the caller pins (for block 170:
  00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee).
Exit code 0: every byte commitment matches.
"""
import hashlib
import json
import re
import sys
def _bytes(text, size=None):
    if (not isinstance(text, str) or not 0 < len(text) <= 2_000_000
            or (size is not None and len(text) != size * 2)
            or len(text) % 2 or not re.fullmatch('[0-9a-f]+', text)):
        raise ValueError('non-canonical fixture hex')
    return bytes.fromhex(text)


def _hash(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def verify_vector(vector, anchor):
    """Check byte commitments against a caller-pinned display-order block id."""
    if not isinstance(vector, dict):
        return False
    try:
        header = _bytes(vector['header'], 80)
        block_hash = _hash(header)[::-1]
        if block_hash != _bytes(anchor, 32) or block_hash != _bytes(vector['block_id'], 32):
            return False
        tx = _bytes(vector['stripped_tx'])
        if len(tx) == 64:  # cannot distinguish a raw hash-pair preimage
            return False
        node = _hash(tx)
        if node[::-1] != _bytes(vector['txid'], 32):
            return False
        branch, index = vector['branch'], vector['index']
        if (type(index) is not int or not isinstance(branch, list)
                or len(branch) > 32 or not 0 <= index < (1 << len(branch))):
            return False
        for item in branch:
            sibling = _bytes(item, 32)[::-1]
            if sibling == node:
                return False
            node = _hash(sibling + node if index & 1 else node + sibling)
            index >>= 1
        return node == header[36:68]
    except (KeyError, ValueError):
        return False


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        ok = verify_vector(json.load(f), sys.argv[2])
    print("ok" if ok else "mismatch")
    sys.exit(0 if ok else 1)
