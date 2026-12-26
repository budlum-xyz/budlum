#!/usr/bin/env python3
"""Validate the public ceremony records and assemble the rehearsal genesis.

The records are the public files of `bud validator init`, `bud work init` and
`bud domain quorum-init`. This script takes no private field, refuses one key
under two names, lets `bud genesis assemble` judge the proofs, checks that the
genesis holds the records it was given and no others, and publishes it once
with its digest.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


BLS_SCHEME = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
# The byte length of a public field, or the longest one a lane key may have:
# its row decides the exact length, and `bud` reads the row.
PUBLIC_KEY_LENGTHS = {
    "bls_public_key": 96,
    "pop_signature": 48,
    "hcle_commitment": 32,
}
MAX_LANE_KEY_BYTES = 128
AUTHORITY_KEY_BYTES = 32 + 2592
TEMPLATE_FIELDS = (
    "chain_id",
    "allocations",
    "block_reward",
    "base_fee",
    "gas_schedule",
    "bud_tokenomics",
    "bud",
)
CHAIN_ID = 45261
MIN_FULL_VALIDATORS = 8
MIN_WORK_MEMBERS = 8
MIN_ECHO_SIGNERS = 4
MAX_RECORD_BYTES = 256 * 1024
POA_DOMAIN = 4
BFT_DOMAIN = 3


class Refusal(Exception):
    """An invalid rehearsal input or output that must not be published."""


def refuse(message):
    raise Refusal(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"non-JSON numeric constant {value!r}")


def load_json(path, label, max_bytes=None):
    try:
        if max_bytes is not None and path.stat().st_size > max_bytes:
            refuse(f"{label} exceeds {max_bytes} bytes")
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except Refusal:
        raise
    except (OSError, UnicodeError, ValueError) as error:
        refuse(f"cannot read {label} as strict JSON: {error}")


def is_sensitive_field(name):
    normalized = "".join(character.lower() for character in name if character.isalnum())
    return any(token in normalized for token in ("private", "secret", "mnemonic", "seed"))


def check_fields(value, required, optional, label):
    if not isinstance(value, dict):
        refuse(f"{label} must be a JSON object")
    missing = required - value.keys()
    if missing:
        refuse(f"{label} is missing required public fields: {', '.join(sorted(missing))}")
    unexpected = value.keys() - required - optional
    if unexpected:
        if any(is_sensitive_field(name) for name in unexpected):
            refuse(f"{label} contains a private or secret field")
        if "class" in unexpected:
            refuse(
                f"{label} is not a `bud validator init` record; Full is derived from "
                "complete consensus keys, not a class label"
            )
        refuse(f"{label} has unsupported fields: {', '.join(sorted(unexpected))}")


def normalize_address(value, label):
    if not isinstance(value, str):
        refuse(f"{label}.validator must be a 32-byte hexadecimal address")
    address = value[2:] if value.startswith(("0x", "0X")) else value
    if re.fullmatch(r"[0-9a-fA-F]{64}", address) is None:
        refuse(f"{label}.validator must be a 32-byte hexadecimal address")
    address = address.lower()
    if address == "0" * 64:
        refuse(f"{label}.validator must not be the zero address")
    return address


def public_bytes(value, field, label):
    expected = PUBLIC_KEY_LENGTHS[field]
    if (
        not isinstance(value, list)
        or len(value) != expected
        or any(type(byte) is not int or byte < 0 or byte > 255 for byte in value)
    ):
        refuse(f"{label}.{field} must be a {expected}-byte public value")
    return bytes(value)


def validate_template(path):
    template = load_json(path, "rehearsal template", MAX_RECORD_BYTES)
    if not isinstance(template, dict):
        refuse("rehearsal template must be a JSON object")
    if template.get("chain_id") != CHAIN_ID:
        refuse("rehearsal template must use testnet chain id 45261")
    if template.get("validators") != [] or template.get("validator_consensus_keys", []) != []:
        refuse("rehearsal template must not contain validators or consensus keys")
    if template.get("allocations") != []:
        refuse("rehearsal template must not contain extra allocations")
    timestamp = template.get("timestamp")
    if type(timestamp) is not int or timestamp < 0:
        refuse("rehearsal template must contain a non-negative integer timestamp")
    for field in ("gas_schedule", "bud_tokenomics", "bud"):
        if not isinstance(template.get(field), dict):
            refuse(f"rehearsal template must contain {field}")
    return template


def lane_bytes(value, label):
    """A lane key given as a byte array."""
    if (
        not isinstance(value, list)
        or not 0 < len(value) <= MAX_LANE_KEY_BYTES
        or any(type(byte) is not int or byte < 0 or byte > 255 for byte in value)
    ):
        refuse(f"{label} must be a public lane key of at most {MAX_LANE_KEY_BYTES} bytes")
    return bytes(value)


def public_hex(value, label, length=None):
    """A public value given in hex: of `length` bytes, or as long as a lane key."""
    if not isinstance(value, str) or re.fullmatch(r"(0[xX])?([0-9a-fA-F]{2})+", value) is None:
        refuse(f"{label} must be hexadecimal")
    decoded = bytes.fromhex(value[2:] if value[:2] in ("0x", "0X") else value)
    if length is not None and len(decoded) != length:
        refuse(f"{label} must be a {length}-byte public value")
    if length is None and len(decoded) > MAX_LANE_KEY_BYTES:
        refuse(f"{label} must be a public lane key of at most {MAX_LANE_KEY_BYTES} bytes")
    return decoded.hex()


class Unique:
    """The public keys seen so far: no two records name one key."""

    def __init__(self):
        self.seen = {}

    def add(self, field, value, records):
        if value in self.seen.setdefault(field, set()):
            refuse(f"duplicate {field} across {records} records")
        self.seen[field].add(value)


def record_files(directory, label):
    try:
        paths = sorted(directory.glob("*.json"), key=lambda path: path.name)
    except OSError as error:
        refuse(f"cannot list the {label} directory: {error}")
    if not paths:
        refuse(f"no {label} files in {directory}")
    return paths


def load_record(path, label):
    if path.is_symlink() or not path.is_file():
        refuse(f"{label} entry {path.name!r} is not a regular file")
    label = f"{label} {path.name!r}"
    record = load_json(path, label, MAX_RECORD_BYTES)
    if isinstance(record, dict) and not isinstance(record.get("moniker", ""), str):
        refuse(f"{label}.moniker must be a string")
    return record, label


def write_staged(staging_dir, prefix, records):
    staging_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    paths = []
    for index, record in enumerate(records):
        destination = staging_dir / f"{prefix}-{index:04d}.json"
        with destination.open("x", encoding="utf-8") as output:
            json.dump(record, output, sort_keys=True, separators=(",", ":"))
            output.write("\n")
        paths.append(destination)
    return paths


def stage_public_records(registrations_dir, staging_dir):
    """Stage the validators' records without what the genesis does not hold.

    Returns what the genesis must hold of each, by validator address.
    """
    records = []
    unique = Unique()
    for path in record_files(registrations_dir, "registration"):
        record, label = load_record(path, "registration")
        check_fields(
            record,
            {"validator", "registration"},
            {"moniker", "peer_key", "lane_standby_key"},
            label,
        )

        address = normalize_address(record["validator"], label)
        if any(address == known["validator"] for known in records):
            refuse(f"duplicate validator address {address}")

        registration = record["registration"]
        registration_fields = set(PUBLIC_KEY_LENGTHS) | {"scheme_id", "lane_key", "hcle_length"}
        check_fields(registration, registration_fields, set(), f"{label}.registration")
        if registration["scheme_id"] != BLS_SCHEME:
            refuse(f"{label}.registration.scheme_id is not the pinned testnet BLS suite")
        length = registration["hcle_length"]
        if type(length) is not int or length <= 0:
            refuse(f"{label}.registration.hcle_length must be a positive integer")

        public_registration = {"scheme_id": BLS_SCHEME, "hcle_length": length}
        for field in PUBLIC_KEY_LENGTHS:
            key_bytes = public_bytes(registration[field], field, f"{label}.registration")
            unique.add(field, key_bytes, "validator")
            public_registration[field] = list(key_bytes)
        lane_key = lane_bytes(registration["lane_key"], f"{label}.registration.lane_key")
        unique.add("lane_key", lane_key.hex(), "validator")
        public_registration["lane_key"] = list(lane_key)

        # OperatorRecord's moniker is display-only and is not part of genesis.
        # Omitting it ensures arbitrary operator metadata is never published.
        staged = {"validator": address, "registration": public_registration}
        if "lane_standby_key" in record:
            standby = public_hex(record["lane_standby_key"], f"{label}.lane_standby_key")
            unique.add("lane_key", standby, "validator")
            staged["lane_standby_key"] = standby
        # The node's P2P key is public: genesis seats the validator under it
        # so custody deliveries reach its node.
        if "peer_key" in record:
            peer = record["peer_key"]
            if (
                not isinstance(peer, list)
                or len(peer) != 32
                or any(type(byte) is not int or byte < 0 or byte > 255 for byte in peer)
                or not any(peer)
            ):
                refuse(f"{label}.peer_key must be a nonzero 32-byte public key")
            unique.add("peer_key", bytes(peer), "validator")
            staged["peer_key"] = list(peer)
        records.append(staged)

    if len(records) < MIN_FULL_VALIDATORS:
        refuse(
            f"needs at least {MIN_FULL_VALIDATORS} complete Full validator public records, "
            f"got {len(records)}"
        )

    write_staged(staging_dir, "operator", records)
    return {record["validator"]: record for record in records}


def stage_work_members(members_dir, staging_dir):
    """Stage the work-lane members' records, by member address."""
    members = {}
    unique = Unique()
    for path in record_files(members_dir, "work member"):
        record, label = load_record(path, "work member")
        check_fields(
            record,
            {"address", "lane_key", "hcle_commitment"},
            {"standby_key", "moniker"},
            label,
        )
        address = normalize_address(record["address"], label)
        if address in members:
            refuse(f"duplicate work member address {address}")
        staged = {"address": address}
        for field, length in (("lane_key", None), ("hcle_commitment", 32), ("standby_key", None)):
            if field in record:
                value = public_hex(record[field], f"{label}.{field}", length)
                unique.add("hcle_commitment" if length else "lane_key", value, "work member")
                staged[field] = value
        members[address] = staged
    if len(members) < MIN_WORK_MEMBERS:
        refuse(f"needs at least {MIN_WORK_MEMBERS} work member records, got {len(members)}")
    write_staged(staging_dir, "work", members.values())
    return members


def stage_echo_signers(record_paths, staging_dir):
    """Stage the records of the echo domains' signers.

    Returns their public values and the staged files, in the order given.
    """
    signers = {"poa_authority_keys": [], "bft_validators": []}
    records = []
    unique = Unique()
    for path in record_paths:
        record, label = load_record(path, "echo domain record")
        check_fields(record, {"chain_id"}, set(signers), label)
        if record["chain_id"] != CHAIN_ID:
            refuse(f"{label} is not made for chain id {CHAIN_ID}")
        staged = {"chain_id": CHAIN_ID}
        for field, known in signers.items():
            if field not in record:
                continue
            if not isinstance(record[field], list):
                refuse(f"{label}.{field} must be a list")
            staged[field] = []
            for entry in record[field]:
                if field == "poa_authority_keys":
                    public = public_hex(entry, f"{label}.{field}", AUTHORITY_KEY_BYTES)
                    unique.add("authority key", public, "echo domain")
                else:
                    public = echo_validator(entry, f"{label}.{field}", unique)
                staged[field].append(public)
            known.extend(staged[field])
        records.append(staged)
    for field, known in signers.items():
        if len(known) < MIN_ECHO_SIGNERS:
            refuse(f"needs at least {MIN_ECHO_SIGNERS} {field} over all records, got {len(known)}")
    return signers, write_staged(staging_dir, "echo", records)


def echo_validator(entry, label, unique):
    fields = {"address", "bls_public_key", "pop_signature", "lane_key"}
    check_fields(entry, fields, set(), label)
    public = {"address": normalize_address(entry["address"], label)}
    for field, length in (("bls_public_key", 96), ("pop_signature", 48), ("lane_key", None)):
        public[field] = public_hex(entry[field], f"{label}.{field}", length)
    for field, value in public.items():
        unique.add(field, value, "echo domain")
    return public


def heir_start(ledger, period, committee):
    """The heir ledger's contract and where its light client starts."""
    if period < 0:
        refuse("--heir-period must not be negative")
    return {
        "ledger": public_hex(ledger, "--heir-ledger", 20),
        "period": period,
        "committee": public_hex(committee, "--heir-committee", 32),
    }


def reserved_address(tag):
    return f"b0d0{tag:02x}" + "0" * 58


def run_genesis_assembler(ceremony, output_path, timestamp):
    binary = os.environ.get("BUD_BIN", "bud")
    if "/" in binary:
        if not Path(binary).is_file() or not os.access(binary, os.X_OK):
            refuse(f"bud genesis assembler is not executable: {binary}")
    else:
        resolved = shutil.which(binary)
        if resolved is None:
            refuse("bud genesis assembler not found; build it or set BUD_BIN")
        binary = resolved

    arguments = [
        binary,
        "genesis",
        "assemble",
        "--network",
        "testnet",
        "--operators",
        str(ceremony["operators_dir"]),
        "--work-members",
        str(ceremony["work_dir"]),
        "--community",
        reserved_address(1),
        "--liquidity",
        reserved_address(2),
        "--ecosystem",
        reserved_address(3),
        "--team",
        reserved_address(4),
        "--burn-reserve",
        reserved_address(5),
        "--timestamp-ms",
        str(timestamp),
        "--heir-ledger",
        "0x" + ceremony["heir"]["ledger"],
        "--heir-period",
        str(ceremony["heir"]["period"]),
        "--heir-committee",
        "0x" + ceremony["heir"]["committee"],
        "--out",
        str(output_path),
    ]
    for record in ceremony["echo_files"]:
        arguments += ["--echo-domain-record", str(record)]
    try:
        result = subprocess.run(arguments, check=False)
    except OSError as error:
        refuse(f"cannot start the bud genesis assembler: {error}")
    return result.returncode


def reject_secret_fields(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if is_sensitive_field(key):
                refuse("assembled genesis contains a private or secret field")
            reject_secret_fields(child)
    elif isinstance(value, list):
        for child in value:
            reject_secret_fields(child)


def plain_hex(value):
    """Hex as the records are staged: lower case without a prefix."""
    if isinstance(value, dict):
        return {key: plain_hex(child) for key, child in value.items()}
    if isinstance(value, list):
        return [plain_hex(child) for child in value]
    if isinstance(value, str) and re.fullmatch(r"(0[xX])?[0-9a-fA-F]+", value):
        return (value[2:] if value[:2] in ("0x", "0X") else value).lower()
    return value


def by_address(entries, name, label):
    """The genesis entries by the address in `name`; two under one are refused."""
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        refuse(f"assembled genesis has no list of {label}")
    result = {}
    for entry in entries:
        address = normalize_address(entry.get(name), f"assembled {label}")
        if address in result:
            refuse(f"assembled genesis names one of its {label} twice")
        result[address] = plain_hex(entry)
    return result


def check_lanes_and_echoes(genesis, ceremony):
    if by_address(genesis.get("work_lane"), "address", "work members") != ceremony["work"]:
        refuse("assembled genesis does not match the validated work member records")

    domains = genesis.get("bootstrap_domains")
    if not isinstance(domains, list):
        refuse("assembled genesis names no echo domains")
    echoes = {domain.get("id"): domain for domain in domains if isinstance(domain, dict)}
    authorities = plain_hex(echoes.get(POA_DOMAIN, {}).get("poa_authority_keys", []))
    if sorted(authorities) != sorted(ceremony["echo"]["poa_authority_keys"]):
        refuse("assembled genesis does not match the validated echo authority records")
    validators = by_address(
        echoes.get(BFT_DOMAIN, {}).get("bft_validator_keys"), "address", "echo validators"
    )
    if validators != {entry["address"]: entry for entry in ceremony["echo"]["bft_validators"]}:
        refuse("assembled genesis does not match the validated echo validator records")

    heir = genesis.get("heir")
    checkpoint = heir.get("checkpoint") if isinstance(heir, dict) else None
    if not isinstance(checkpoint, dict) or {
        "ledger": plain_hex(heir.get("ledger_address")),
        "period": checkpoint.get("period"),
        "committee": plain_hex(checkpoint.get("sync_committee_root")),
    } != ceremony["heir"]:
        refuse("assembled genesis does not name the given heir ledger and light client start")


def finalize_genesis(template, assembled_path, ceremony, timestamp_ms):
    expected_records = ceremony["records"]
    expected_count = len(expected_records)
    genesis = load_json(assembled_path, "assembled genesis")
    if not isinstance(genesis, dict):
        refuse("assembled genesis must be a JSON object")
    if type(genesis.get("timestamp")) is not int or genesis["timestamp"] != timestamp_ms:
        refuse("assembled genesis did not retain the selected wall-clock timestamp")
    for field in TEMPLATE_FIELDS:
        if field not in template or genesis.get(field) != template[field]:
            refuse(f"assembled testnet genesis differs from rehearsal template field {field!r}")

    validators = genesis.get("validators")
    keys = genesis.get("validator_consensus_keys")
    if not isinstance(validators, list) or len(validators) != expected_count:
        refuse("assembled genesis validator count differs from the validated records")
    if not isinstance(keys, list) or len(keys) != expected_count:
        refuse("assembled genesis must include one public consensus-key record per validator")
    validators = [normalize_address(address, "assembled genesis") for address in validators]
    if len(set(validators)) != len(validators):
        refuse("assembled genesis contains duplicate validators")

    keys_by_validator = by_address(keys, "validator", "consensus-key records")
    for registration in (entry.get("registration") for entry in keys):
        if not isinstance(registration, dict):
            refuse("assembled genesis contains a malformed consensus-key record")
        for field in PUBLIC_KEY_LENGTHS:
            public_bytes(registration.get(field), field, "assembled consensus-key record")
        lane_bytes(registration.get("lane_key"), "assembled consensus-key record.lane_key")
    if set(keys_by_validator) != set(validators):
        refuse("assembled genesis validator addresses and consensus-key records disagree")
    if keys_by_validator != expected_records:
        refuse("assembled genesis does not match the validated public operator records")
    check_lanes_and_echoes(genesis, ceremony)

    expected_addresses = {
        name: reserved_address(tag)
        for name, tag in (
            ("community", 1),
            ("liquidity", 2),
            ("ecosystem", 3),
            ("team", 4),
            ("burn_reserve", 5),
        )
    }
    if genesis.get("tokenomics_addresses") != expected_addresses:
        refuse("assembled genesis does not use the reserved rehearsal tokenomics destinations")
    if genesis.get("reward_pool") != {"enabled": True}:
        refuse("assembled testnet genesis does not enable the testnet reward pool")

    # What equals the checked-in template was compared above.
    reject_secret_fields(
        {name: value for name, value in genesis.items() if name not in TEMPLATE_FIELDS}
    )
    genesis["ceremony_status"] = "rehearsal"
    genesis["ceremony_note"] = (
        "Rehearsal genesis produced by ops/rehearsal/genesis_rehearsal.py from "
        f"{expected_count} complete Full validator public records and "
        f"{len(ceremony['work'])} work member records. Throwaway network; "
        f"chain id {CHAIN_ID} (testnet)."
    )
    return (json.dumps(genesis, indent=2, sort_keys=True) + "\n").encode("utf-8")


def publish(output_dir, genesis_bytes):
    digest = hashlib.sha256(genesis_bytes).hexdigest()
    digest_bytes = f"{digest}  rehearsal-genesis.json\n".encode("ascii")
    output_dir.mkdir(parents=True, exist_ok=True)
    temporary_paths = []
    try:
        for prefix, content in (
            (".rehearsal-genesis.", genesis_bytes),
            (".rehearsal-digest.", digest_bytes),
        ):
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=prefix, dir=output_dir, delete=False
            ) as output:
                temporary_paths.append(Path(output.name))
                output.write(content)
                output.flush()
                os.fchmod(output.fileno(), 0o644)
                os.fsync(output.fileno())
        # A pair of independent renames is not atomic. Remove any old digest
        # before replacing the genesis so an interrupted publish cannot leave
        # a stale digest next to the new file. Readers must verify the digest.
        (output_dir / "rehearsal-genesis.sha256").unlink(missing_ok=True)
        os.replace(temporary_paths[0], output_dir / "rehearsal-genesis.json")
        os.replace(temporary_paths[1], output_dir / "rehearsal-genesis.sha256")
    finally:
        for path in temporary_paths:
            path.unlink(missing_ok=True)
    return digest


def existing_publication(output_dir, template, ceremony):
    """A completed ceremony is immutable, even when this command is retried."""
    genesis_path = output_dir / "rehearsal-genesis.json"
    digest_path = output_dir / "rehearsal-genesis.sha256"
    if not genesis_path.exists() and not digest_path.exists():
        return None
    if not genesis_path.is_file() or not digest_path.is_file():
        refuse("incomplete published ceremony; inspect it before retrying")
    genesis_bytes = genesis_path.read_bytes()
    digest = hashlib.sha256(genesis_bytes).hexdigest()
    if digest_path.read_bytes() != f"{digest}  rehearsal-genesis.json\n".encode("ascii"):
        refuse("published genesis digest does not match; refusing to replace it")
    existing = load_json(genesis_path, "published genesis")
    timestamp_ms = existing.get("timestamp") if isinstance(existing, dict) else None
    if type(timestamp_ms) is not int or timestamp_ms > time.time_ns() // 1_000_000 + 60_000:
        refuse("published genesis timestamp is invalid or in the future")
    try:
        expected = finalize_genesis(template, genesis_path, ceremony, timestamp_ms)
    except Refusal as error:
        refuse(f"the published genesis was made from other records: {error}")
    if genesis_bytes != expected:
        refuse("published genesis differs from the validated public records")
    return digest


def arguments(argv):
    parser = argparse.ArgumentParser(
        prog="genesis_rehearsal.py",
        description="Assemble and publish a rehearsal genesis from public ceremony records. "
        "Set BUD_BIN when `bud` is not on the PATH.",
    )
    parser.add_argument(
        "registrations_dir", type=Path, help="the validators' records (`bud validator init`)"
    )
    parser.add_argument(
        "output_dir",
        type=Path,
        nargs="?",
        default=Path("docs/rehearsal"),
        help="where the genesis and its digest go",
    )
    parser.add_argument(
        "--work-members",
        type=Path,
        required=True,
        help="the directory of the work lane members' records (`bud work init`)",
    )
    parser.add_argument(
        "--echo-domain-record",
        type=Path,
        action="append",
        required=True,
        help="a public record of echo domain signers (`bud domain quorum-init`); repeatable",
    )
    parser.add_argument(
        "--heir-ledger", required=True, help="the anchor log contract on the heir's ledger"
    )
    parser.add_argument(
        "--heir-period",
        type=int,
        required=True,
        help="the sync committee period the heir's light client starts in",
    )
    parser.add_argument(
        "--heir-committee", required=True, help="the SSZ root of that period's committee"
    )
    return parser.parse_args(argv)


def main(argv):
    options = arguments(argv)
    registrations_dir = options.registrations_dir.resolve()
    work_dir = options.work_members.resolve()
    output_dir = options.output_dir.resolve()
    template_path = Path("config/ceremony-rehearsal-template.json")

    for directory in (registrations_dir, work_dir):
        if not directory.is_dir():
            print(f"record directory does not exist: {directory}", file=sys.stderr)
            return 2
        if output_dir == directory or directory in output_dir.parents:
            print("genesis rehearsal refused: the output directory must not be inside a record directory", file=sys.stderr)
            return 1
    if not template_path.is_file():
        print(f"rehearsal genesis template is missing: {template_path}", file=sys.stderr)
        return 2

    try:
        template = validate_template(template_path)
        with tempfile.TemporaryDirectory(prefix="budlum-rehearsal-") as temporary:
            temporary_dir = Path(temporary)
            assembled_path = temporary_dir / "assembled-genesis.json"
            ceremony = {
                "operators_dir": temporary_dir / "operators",
                "work_dir": temporary_dir / "work",
                "heir": heir_start(
                    options.heir_ledger, options.heir_period, options.heir_committee
                ),
            }
            ceremony["records"] = stage_public_records(
                registrations_dir, ceremony["operators_dir"]
            )
            ceremony["work"] = stage_work_members(work_dir, ceremony["work_dir"])
            ceremony["echo"], ceremony["echo_files"] = stage_echo_signers(
                options.echo_domain_record, temporary_dir / "echo"
            )
            record_count = len(ceremony["records"])
            digest = existing_publication(output_dir, template, ceremony)
            if digest is not None:
                print(f"existing rehearsal genesis verified ({record_count} Full validators; SHA-256 {digest})")
                return 0
            print(
                f"preflight accepted {record_count} complete public operator records and "
                f"{len(ceremony['work'])} work member records; "
                "the node CLI will validate their proofs",
                file=sys.stderr,
            )
            # The checked-in template's stamp is a schema fixture, not the
            # clock of a live rehearsal: a future stamp cannot produce slots.
            timestamp_ms = time.time_ns() // 1_000_000
            assembler_status = run_genesis_assembler(ceremony, assembled_path, timestamp_ms)
            if assembler_status != 0:
                return assembler_status
            genesis_bytes = finalize_genesis(template, assembled_path, ceremony, timestamp_ms)
        digest = publish(output_dir, genesis_bytes)
    except Refusal as error:
        print(f"genesis rehearsal refused: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"genesis rehearsal failed: {error}", file=sys.stderr)
        return 1

    print(
        f"rehearsal genesis written to {output_dir / 'rehearsal-genesis.json'} "
        f"({record_count} Full validators; SHA-256 {digest})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
