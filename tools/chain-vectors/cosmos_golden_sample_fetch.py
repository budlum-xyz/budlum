#!/usr/bin/env python3
"""Fetch a real cosmoshub-4 commit and write it as a golden sample in the
shape the Tendermint adapter fixtures use.

Usage: cosmos_golden_sample_fetch.py [HEIGHT]
  Output directory: SAMPLE_DIR environment variable, default ".".
Reads the public RPC only; no secrets. Only block_id_flag == 2 (commit)
signatures are kept: absent and nil votes stay out. Verify the result with
cosmos_golden_sample_verify.py, which shares no code with Budlum.
"""
import base64
import datetime as dt
import json
import os
import sys
import urllib.request

RPC = "https://cosmos-rpc.publicnode.com:443"


def get(path):
    with urllib.request.urlopen(RPC + path, timeout=40) as r:
        d = json.load(r)
    if "error" in d:
        raise SystemExit(f"{path}: {d['error']}")
    return d["result"]


def ts(s):
    base, _, frac = s.rstrip("Z").partition(".")
    sec = int(dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp())
    return sec, (int((frac + "000000000")[:9]) if frac else 0)


def main(argv):
    height = int(argv[0]) if argv else int(get("/status")["sync_info"]["latest_block_height"]) - 3
    c = get(f"/commit?height={height}")["signed_header"]
    hdr, com = c["header"], c["commit"]
    vals, page = [], 1
    while True:
        v = get(f"/validators?height={height}&per_page=100&page={page}")
        vals += v["validators"]
        if len(vals) >= int(v["total"]):
            break
        page += 1
    hx = str.lower
    sec, nanos = ts(hdr["time"])
    bid, lbid = com["block_id"], hdr["last_block_id"]
    sigs = []
    for s in com["signatures"]:
        if s["block_id_flag"] != 2:
            continue
        ssec, snanos = ts(s["timestamp"])
        sigs.append({"validator_address": hx(s["validator_address"]), "timestamp_seconds": ssec,
                     "timestamp_nanos": snanos, "signature": base64.b64decode(s["signature"]).hex()})
    fx = {
        "source": {"rpc": RPC, "calls": [f"/commit?height={height}", f"/validators?height={height}"],
                   "fetched_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),
                   "note": "Golden sample, reduced to the fields the adapter reads. All signatures verify under the canonical precommit encoding."},
        "chain_id": hdr["chain_id"], "height": int(hdr["height"]), "round": int(com["round"]),
        "block_hash": hx(bid["hash"]), "parts_total": int(bid["parts"]["total"]), "parts_hash": hx(bid["parts"]["hash"]),
        "app_hash": hx(hdr["app_hash"]), "commit_time_seconds": sec, "commit_time_nanos": nanos,
        "version_block": int(hdr["version"]["block"]),
        "validators_hash": hx(hdr["validators_hash"]), "next_validators_hash": hx(hdr["next_validators_hash"]),
        "consensus_hash": hx(hdr["consensus_hash"]), "last_commit_hash": hx(hdr["last_commit_hash"]),
        "data_hash": hx(hdr["data_hash"]), "last_results_hash": hx(hdr["last_results_hash"]),
        "evidence_hash": hx(hdr["evidence_hash"]), "proposer_address": hx(hdr["proposer_address"]),
        "last_block_hash": hx(lbid["hash"]), "last_parts_total": int(lbid["parts"]["total"]),
        "last_parts_hash": hx(lbid["parts"]["hash"]),
        "validators": [{"address": hx(v["address"]), "public_key": base64.b64decode(v["pub_key"]["value"]).hex(),
                        "voting_power": int(v["voting_power"])} for v in vals],
        "signatures": sigs,
    }
    out = os.path.join(os.environ.get("SAMPLE_DIR", "."), f"cosmoshub-4-{height}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(fx, f, separators=(",", ":"))
    print(f"written {out}: validators={len(fx['validators'])} signatures={len(sigs)} height={height} time={hdr['time']}")


if __name__ == "__main__":
    main(sys.argv[1:])
