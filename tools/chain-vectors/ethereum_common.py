"""Shared Ethereum light-client helpers: the beacon API fetch, the SSZ
`hash_tree_root(SyncCommittee)` and a generalized-index branch fold."""
import hashlib
import json
import os
import urllib.request

BEACON = os.environ.get("BEACON", "https://lodestar-mainnet.chainsafe.io")


def sha(b):
    return hashlib.sha256(b).digest()


def hx(s):
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def pk_root(pk):
    """A 48-byte BLS public key is two 32-byte chunks."""
    return sha(pk[:32] + pk[32:] + b"\x00" * 16)


def committee_root(pubkeys, aggregate):
    chunks = [pk_root(p) for p in pubkeys]
    while len(chunks) > 1:
        chunks = [sha(chunks[i] + chunks[i + 1]) for i in range(0, len(chunks), 2)]
    return sha(chunks[0] + pk_root(aggregate))


def fold(leaf, branch, gindex):
    index = gindex - (1 << len(branch))
    if index < 0:
        raise ValueError("generalized index does not fit the branch length")
    node = leaf
    for i, sibling in enumerate(branch):
        node = sha(sibling + node) if (index >> i) & 1 else sha(node + sibling)
    return node


def fetch_update(period):
    req = urllib.request.Request(
        f"{BEACON}/eth/v1/beacon/light_client/updates?start_period={period}&count=1",
        headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.load(r)
    if not data:
        raise SystemExit(f"period {period}: the node returned no update (it may not keep that period)")
    return data[0]
