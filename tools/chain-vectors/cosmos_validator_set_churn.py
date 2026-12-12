#!/usr/bin/env python3
"""cosmoshub-4: how often does validators_hash change? (public RPC, read only)

Usage: cosmos_validator_set_churn.py [BLOCKS=600]
  Starts 50 blocks below the tip (fresh, not pruned); prints the result.
"""
import json
import sys
import time
import urllib.request

RPC = "https://cosmos-rpc.publicnode.com:443"


def get(path):
    last = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(RPC + path, timeout=25) as r:
                return json.load(r)["result"]
        except Exception as e:  # noqa: BLE001 - retried, then reported
            last = e
            time.sleep(1.5 * (attempt + 1))
    raise SystemExit(f"RPC error {path}: {last}")


def main(argv):
    latest = int(get("/status")["sync_info"]["latest_block_height"])
    span = int(argv[0]) if argv else 600
    hi = latest - 50
    lo = hi - span + 1
    metas = {}
    h = hi
    while h >= lo:
        a = max(lo, h - 19)
        for m in get(f"/blockchain?minHeight={a}&maxHeight={h}")["block_metas"]:
            hd = m["header"]
            metas[int(hd["height"])] = (hd["validators_hash"], hd["next_validators_hash"], hd["time"])
        h = a - 1
        time.sleep(0.25)
    hs = sorted(metas)
    print(f"range: {hs[0]}..{hs[-1]}  blocks: {len(hs)}  time: {metas[hs[0]][2]} -> {metas[hs[-1]][2]}")
    changes = [x for x in hs[1:] if metas[x][0] != metas[x - 1][0]]
    mismatch = [x for x in hs[1:] if metas[x][0] != metas[x - 1][1]]
    print(f"distinct validators_hash: {len({metas[x][0] for x in hs})}")
    print(f"blocks whose validators_hash differs from the previous block: {len(changes)} / {len(hs) - 1}")
    print(f"protocol health: H.validators_hash != (H-1).next_validators_hash in {len(mismatch)} blocks (must be 0)")
    if changes:
        runs = sorted(b - a for a, b in zip([hs[0]] + changes, changes + [hs[-1] + 1]))
        print(f"blocks one set lasts: shortest {runs[0]}, median {runs[len(runs) // 2]}, longest {runs[-1]}")
        print("change heights (first 12):", changes[:12])


if __name__ == "__main__":
    main(sys.argv[1:])
