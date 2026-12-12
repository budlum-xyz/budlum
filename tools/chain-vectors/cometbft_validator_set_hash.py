#!/usr/bin/env python3
"""Independent reference for CometBFT `ValidatorSet.Hash()` (no Budlum code).

Usage: cometbft_validator_set_hash.py SET.json
SET.json fields: validators_hash (hex), validators = [{address, public_key,
voting_power}] (the golden-sample shape cosmos_golden_sample_fetch.py writes).
No network, no secrets. Exit code 0: the chain-order root equals the header.
"""
import json
import sys

from cometbft_common import chain_order, validator_set_hash


def main(path):
    with open(path, encoding="utf-8") as f:
        fx = json.load(f)
    vals = fx["validators"]
    header = fx["validators_hash"].lower()
    chain_root = validator_set_hash(chain_order(vals)).hex()
    address_root = validator_set_hash(sorted(vals, key=lambda v: bytes.fromhex(v["address"]))).hex()
    powers = {v["voting_power"] for v in vals}
    print(f"validators: {len(vals)}  distinct powers: {len(powers)}  min/max: {min(powers)}/{max(powers)}")
    print(f"header validators_hash            : {header}")
    print(f"chain order (power desc, address) : {chain_root}  {'EQUAL' if chain_root == header else 'DIFFERENT'}")
    print(f"address order                     : {address_root}  {'EQUAL' if address_root == header else 'DIFFERENT'}")
    return 0 if chain_root == header else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
