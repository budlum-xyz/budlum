#!/usr/bin/env python3
"""Write test vectors from real LightClientUpdates (next committee + branch).

For each period P writes `<fork>-p<P+1>-committee.ssz`: an SSZ SyncCommittee
(512 x 48-byte keys + 48-byte aggregate = 24624 bytes), and prints the Rust
constants a test needs (SSZ root, branch, attested and finalized state roots).

Usage: ethereum_next_committee_fetch.py OUT_DIR [PERIOD ...]   (default 1300 1500 1915)
  BEACON=https://... selects the beacon node. Read only; no secrets.
"""
import os
import sys

from ethereum_common import committee_root, fetch_update, hx


def main(out_dir, periods):
    os.makedirs(out_dir, exist_ok=True)
    for period in periods:
        update = fetch_update(period)
        d = update["data"]
        pubkeys = [hx(k) for k in d["next_sync_committee"]["pubkeys"]]
        aggregate = hx(d["next_sync_committee"]["aggregate_pubkey"])
        if len(pubkeys) != 512 or any(len(p) != 48 for p in pubkeys) or len(aggregate) != 48:
            raise SystemExit(f"period {period}: malformed committee")
        ssz = b"".join(pubkeys) + aggregate
        name = f"{update['version']}-p{period + 1}-committee.ssz"
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(ssz)
        tag = update["version"].upper()
        branch = [hx(b).hex() for b in d["next_sync_committee_branch"]]
        print(f"// {name}: {len(ssz)} bytes, period {period} -> {period + 1}, "
              f"attested slot {d['attested_header']['beacon']['slot']}")
        print(f'const {tag}_NEXT_ROOT: &str = "{committee_root(pubkeys, aggregate).hex()}";')
        print(f'const {tag}_NEXT_ATTESTED_STATE_ROOT: &str = "{hx(d["attested_header"]["beacon"]["state_root"]).hex()}";')
        print(f'const {tag}_NEXT_FINALIZED_STATE_ROOT: &str = "{hx(d["finalized_header"]["beacon"]["state_root"]).hex()}";')
        print(f"const {tag}_NEXT_BRANCH: [&str; {len(branch)}] = [")
        for b in branch:
            print(f'    "{b}",')
        print("];\n")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    main(sys.argv[1], [int(p) for p in sys.argv[2:]] or [1300, 1500, 1915])
