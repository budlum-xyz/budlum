#!/usr/bin/env python3
"""Check which state root a real `LightClientUpdate.next_sync_committee_branch`
opens, independently of Budlum code.

The consensus specs prove `next_sync_committee` in the attested header's
state; `SszCommitteeRotation::finalized_state_root` keeps its wire name but
must carry that root. This script confirms it on mainnet data.

Usage: ethereum_next_committee_branch_check.py [PERIOD ...]   (default 1300 1500 1915)
  BEACON=https://... selects the beacon node. Read only; no secrets.
Exit code 0: every branch opened attested.state_root.
Fork shape comes from the branch length: Deneb gindex 55 (5 siblings),
Electra/Fulu gindex 87 (6 siblings).
"""
import sys

from ethereum_common import committee_root, fetch_update, fold, hx

NEXT_SYNC_COMMITTEE_FIELD = 23


def main(periods):
    ok = True
    for period in periods:
        update = fetch_update(period)
        d = update["data"]
        pubkeys = [hx(k) for k in d["next_sync_committee"]["pubkeys"]]
        aggregate = hx(d["next_sync_committee"]["aggregate_pubkey"])
        branch = [hx(b) for b in d["next_sync_committee_branch"]]
        gindex = (1 << len(branch)) + NEXT_SYNC_COMMITTEE_FIELD
        root = fold(committee_root(pubkeys, aggregate), branch, gindex)
        attested = hx(d["attested_header"]["beacon"]["state_root"])
        finalized = hx(d["finalized_header"]["beacon"]["state_root"])
        bits = hx(d["sync_aggregate"]["sync_committee_bits"])
        print(f"period {period} {update['version']:7s} gindex {gindex} branch {len(branch)} | "
              f"attested slot {d['attested_header']['beacon']['slot']} signature slot {d['signature_slot']} | "
              f"participation {sum(bin(b).count('1') for b in bits)}/512 | "
              f"branch -> attested.state_root: {'EQUAL' if root == attested else 'DIFFERENT'} | "
              f"branch -> finalized.state_root: {'EQUAL' if root == finalized else 'different'}")
        ok = ok and root == attested
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main([int(p) for p in sys.argv[1:]] or [1300, 1500, 1915]))
