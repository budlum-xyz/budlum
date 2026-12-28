"""Regression tests for the public-operator-record ceremony."""

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock


REPOSITORY = Path(__file__).resolve().parents[3]
SCRIPT = REPOSITORY / "ops/rehearsal/genesis_rehearsal.py"
TEMPLATE = REPOSITORY / "config/ceremony-rehearsal-template.json"
BLS_SCHEME = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
HEIR = {
    "--heir-ledger": "0x" + "0b" * 20,
    "--heir-period": "1300",
    "--heir-committee": "0x" + "cd" * 32,
}


FAKE_BUD = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import os
    import sys
    from pathlib import Path

    args = sys.argv[1:]
    if args[:2] != ["genesis", "assemble"]:
        raise SystemExit("wrong bud subcommand")
    if os.environ.get("BUD_TEST_FAIL") == "1":
        raise SystemExit(9)

    def option(name):
        try:
            return args[args.index(name) + 1]
        except (ValueError, IndexError):
            raise SystemExit(f"missing {name}")

    if option("--network") != "testnet":
        raise SystemExit("wrong network")
    operators = Path(option("--operators"))
    out = Path(option("--out"))
    template = json.loads(Path("config/ceremony-rehearsal-template.json").read_text(encoding="utf-8"))
    paths = sorted(operators.glob("*.json"))
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    members = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(Path(option("--work-members")).glob("*.json"))
    ]
    echoes = [
        json.loads(Path(args[place + 1]).read_text(encoding="utf-8"))
        for place, name in enumerate(args)
        if name == "--echo-domain-record"
    ]
    Path(os.environ["BUD_TEST_CALLS"]).write_text(
        json.dumps(
            {
                "args": args,
                "staged_names": [path.name for path in paths],
                "staged_records": records,
                "staged_members": members,
            }
        ),
        encoding="utf-8",
    )
    for record in records:
        if set(record) - {"peer_key", "lane_standby_key"} != {"validator", "registration"}:
            raise SystemExit("staged record contains non-public metadata")

    genesis = {
        field: template[field]
        for field in (
            "chain_id", "allocations", "block_reward", "base_fee", "gas_schedule",
            "timestamp", "bud_tokenomics", "bud",
        )
    }
    genesis["timestamp"] = int(option("--timestamp-ms"))
    genesis["validators"] = [record["validator"] for record in records]
    genesis["validator_consensus_keys"] = [dict(record) for record in records]
    genesis["work_lane"] = members
    genesis["bootstrap_domains"] = [
        {"id": 3, "bft_validator_keys": [
            entry for echo in echoes for entry in echo.get("bft_validators", [])
        ]},
        {"id": 4, "poa_authority_keys": [
            key for echo in echoes for key in echo.get("poa_authority_keys", [])
        ]},
    ]
    genesis["heir"] = {
        "ledger_address": option("--heir-ledger"),
        "checkpoint": {
            "period": int(option("--heir-period")),
            "sync_committee_root": option("--heir-committee"),
        },
    }
    genesis["tokenomics_addresses"] = {
        name: "b0d0" + f"{tag:02x}" + "0" * 58
        for name, tag in (
            ("community", 1), ("liquidity", 2), ("ecosystem", 3),
            ("team", 4), ("burn_reserve", 5),
        )
    }
    genesis["reward_pool"] = {"enabled": True}
    mutation = os.environ.get("BUD_TEST_MUTATION")
    if mutation == "address":
        genesis["validators"][0] = "ff" * 32
        genesis["validator_consensus_keys"][0]["validator"] = "ff" * 32
    elif mutation == "key":
        genesis["validator_consensus_keys"][0]["registration"]["bls_public_key"][0] ^= 1
    elif mutation == "bool-byte":
        genesis["validator_consensus_keys"][0]["registration"]["hcle_commitment"][0] = True
    elif mutation == "standby":
        del genesis["validator_consensus_keys"][0]["lane_standby_key"]
    elif mutation == "member":
        genesis["work_lane"][0]["lane_key"] = "ff" * 76
    elif mutation == "authority":
        genesis["bootstrap_domains"][1]["poa_authority_keys"].pop()
    elif mutation == "echo-validator":
        genesis["bootstrap_domains"][0]["bft_validator_keys"][0]["lane_key"] = "ff" * 72
    elif mutation == "heir":
        genesis["heir"]["checkpoint"]["period"] += 1
    elif mutation == "reorder":
        genesis["validators"].reverse()
        genesis["validator_consensus_keys"].reverse()
    out.write_text(json.dumps(genesis), encoding="utf-8")
    print(f"assembled {len(records)} records")
    """
)


def public_record(index):
    byte = index + 1
    return {
        "validator": f"{index + 1:064x}",
        "registration": {
            "scheme_id": BLS_SCHEME,
            "bls_public_key": [byte] * 96,
            "pop_signature": [byte] * 48,
            "lane_key": [byte] * 72,
            "hcle_commitment": [byte] * 32,
            "hcle_length": 1 << 20,
        },
        "moniker": f"operator-{index}",
        "lane_standby_key": f"{byte + 0x80:02x}" * 76,
    }


def work_record(index):
    byte = index + 1
    return {
        "address": f"{index + 0x100:064x}",
        "lane_key": f"{byte:02x}" * 76,
        "hcle_commitment": f"{byte:02x}" * 32,
        "standby_key": f"{byte + 0x80:02x}" * 72,
        "moniker": f"member-{index}",
    }


def echo_records():
    """One record of four authorities, and one record for each BFT validator."""
    authorities = [f"{index + 1:02x}" * (32 + 2592) for index in range(4)]
    return [{"chain_id": 45261, "poa_authority_keys": authorities}] + [
        {
            "chain_id": 45261,
            "bft_validators": [
                {
                    "address": f"{index + 0x200:064x}",
                    "bls_public_key": f"{index + 1:02x}" * 96,
                    "pop_signature": f"{index + 1:02x}" * 48,
                    "lane_key": f"{index + 1:02x}" * 72,
                }
            ],
        }
        for index in range(4)
    ]


class GenesisRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        shutil.copyfile(TEMPLATE, self.root / "config/ceremony-rehearsal-template.json")
        self.records = self.root / "records"
        self.records.mkdir()
        self.members = self.root / "members"
        self.members.mkdir()
        self.work = [work_record(index) for index in range(8)]
        self.echoes = echo_records()
        self.heir = dict(HEIR)
        self.output = self.root / "output"
        self.fake_bud = self.root / "fake-bud"
        self.fake_bud.write_text(FAKE_BUD, encoding="utf-8")
        self.fake_bud.chmod(0o755)
        self.call_log = self.root / "bud-calls.json"

    def run_ceremony(self, records, fail_assembly=False, mutation=None):
        for filename, record in records:
            (self.records / filename).write_text(json.dumps(record), encoding="utf-8")
        for index, record in enumerate(self.work):
            (self.members / f"member-{index}.json").write_text(json.dumps(record), encoding="utf-8")
        options = ["--work-members", str(self.members)]
        for index, record in enumerate(self.echoes):
            path = self.root / f"echo-{index}.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            options += ["--echo-domain-record", str(path)]
        for name, value in self.heir.items():
            options += [name, value]
        env = os.environ.copy()
        env["BUD_BIN"] = str(self.fake_bud)
        env["BUD_TEST_CALLS"] = str(self.call_log)
        if fail_assembly:
            env["BUD_TEST_FAIL"] = "1"
        if mutation:
            env["BUD_TEST_MUTATION"] = mutation
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.records), str(self.output), *options],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )

    def assert_refused_before_assembly(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.call_log.exists(), "invalid records reached the genesis assembler")
        self.assertFalse((self.output / "rehearsal-genesis.json").exists())
        self.assertFalse((self.output / "rehearsal-genesis.sha256").exists())

    def test_full_class_label_without_operator_record_is_refused(self):
        result = self.run_ceremony(
            [(f"operator-{index}.json", {"class": "Full"}) for index in range(8)]
        )
        self.assert_refused_before_assembly(result)

    def test_duplicate_validator_addresses_are_refused(self):
        record = public_record(0)
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index in range(8)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("duplicate validator address", result.stderr)

    def test_duplicate_consensus_keys_are_refused(self):
        records = [public_record(index) for index in range(8)]
        records[1]["registration"]["bls_public_key"] = list(
            bytes(records[0]["registration"]["bls_public_key"])
        )
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("duplicate bls_public_key", result.stderr)

    def test_private_material_is_refused_instead_of_published(self):
        records = [public_record(index) for index in range(8)]
        records[0]["private_key"] = "SENTINEL-PRIVATE-KEY"
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assert_refused_before_assembly(result)
        self.assertNotIn("SENTINEL-PRIVATE-KEY", result.stdout + result.stderr)

    def test_private_material_of_a_member_or_an_echo_signer_is_refused(self):
        operators = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
        for place in ("member", "echo", "echo validator"):
            with self.subTest(place=place):
                self.work = [work_record(index) for index in range(8)]
                self.echoes = echo_records()
                holder = {
                    "member": self.work[0],
                    "echo": self.echoes[0],
                    "echo validator": self.echoes[1]["bft_validators"][0],
                }[place]
                holder["secret_seed"] = "SENTINEL-PRIVATE-KEY"
                result = self.run_ceremony(operators)
                self.assert_refused_before_assembly(result)
                self.assertIn("private or secret field", result.stderr)
                self.assertNotIn("SENTINEL-PRIVATE-KEY", result.stdout + result.stderr)

    def test_too_few_or_repeated_members_and_echo_signers_are_refused(self):
        operators = [(f"operator-{index}.json", public_record(index)) for index in range(8)]

        def seven_members():
            (self.members / "member-7.json").unlink(missing_ok=True)
            self.work.pop()

        def one_member_key_twice():
            self.work[1]["lane_key"] = "0x" + self.work[0]["lane_key"].upper()

        def too_few_authorities():
            self.echoes[0]["poa_authority_keys"].pop()

        def one_authority_twice():
            self.echoes[0]["poa_authority_keys"][1] = self.echoes[0]["poa_authority_keys"][0]

        def another_chain():
            self.echoes[1]["chain_id"] = 45260

        def short_ledger():
            self.heir["--heir-ledger"] = "0x0b"

        for change, said in (
            (seven_members, "at least 8 work member"),
            (one_member_key_twice, "duplicate lane_key"),
            (too_few_authorities, "at least 4 poa_authority_keys"),
            (one_authority_twice, "duplicate authority key"),
            (another_chain, "chain id 45261"),
            (short_ledger, "20-byte"),
        ):
            with self.subTest(change=change.__name__):
                self.work = [work_record(index) for index in range(8)]
                self.echoes = echo_records()
                self.heir = dict(HEIR)
                change()
                result = self.run_ceremony(operators)
                self.assert_refused_before_assembly(result)
                self.assertIn(said, result.stderr)

    def test_an_input_the_assembler_needs_cannot_be_left_out(self):
        operators = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
        for name in HEIR:
            with self.subTest(name=name):
                self.heir = {key: value for key, value in HEIR.items() if key != name}
                result = self.run_ceremony(operators)
                self.assert_refused_before_assembly(result)
                self.assertIn(name, result.stderr)

    def test_fewer_than_eight_complete_records_are_refused(self):
        result = self.run_ceremony(
            [(f"operator-{index}.json", public_record(index)) for index in range(7)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("at least 8", result.stderr)

    def test_filename_is_data_and_not_executable_code(self):
        malicious_name = (
            "record', (__import__('pathlib').Path('sentinel').touch() or 'r')) "
            "or open('ignored.json"
        )
        records = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
        records[0] = (malicious_name, public_record(0))

        result = self.run_ceremony(records)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "sentinel").exists())
        call = json.loads(self.call_log.read_text(encoding="utf-8"))
        self.assertEqual(
            call["staged_names"],
            [f"operator-{index:04d}.json" for index in range(8)],
        )

    def test_assembled_genesis_uses_address_and_public_key_records(self):
        records = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
        result = self.run_ceremony(records)

        self.assertEqual(result.returncode, 0, result.stderr)
        genesis_path = self.output / "rehearsal-genesis.json"
        genesis_text = genesis_path.read_text(encoding="utf-8")
        genesis = json.loads(genesis_text)
        self.assertEqual(stat.S_IMODE(genesis_path.stat().st_mode), 0o644)
        self.assertEqual(len(genesis["validators"]), 8)
        self.assertTrue(all(isinstance(address, str) for address in genesis["validators"]))
        self.assertEqual(len(genesis["validator_consensus_keys"]), 8)
        self.assertEqual(
            {entry["validator"] for entry in genesis["validator_consensus_keys"]},
            set(genesis["validators"]),
        )
        self.assertEqual(
            [entry["lane_standby_key"] for entry in genesis["validator_consensus_keys"]],
            [public_record(index)["lane_standby_key"] for index in range(8)],
        )
        self.assertEqual(len(genesis["work_lane"]), 8)
        self.assertNotIn("moniker", genesis_text)
        # The quoted key: `class_fault_ppm` is a storage parameter, not a record's label.
        self.assertNotIn('"class"', genesis_text)
        self.assertEqual(genesis["ceremony_status"], "rehearsal")
        digest = (self.output / "rehearsal-genesis.sha256").read_text(encoding="utf-8").split()
        self.assertEqual(digest[0], hashlib.sha256(genesis_path.read_bytes()).hexdigest())
        self.assertEqual(digest[1], "rehearsal-genesis.json")

    def test_a_node_peer_key_reaches_the_staged_record(self):
        records = [public_record(index) for index in range(8)]
        records[0]["peer_key"] = [0x42] * 32
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        call = json.loads(self.call_log.read_text(encoding="utf-8"))
        staged = [
            record for record in call["staged_records"] if record.get("peer_key") is not None
        ]
        self.assertEqual([record["peer_key"] for record in staged], [[0x42] * 32])

    def test_a_shared_or_zero_peer_key_is_refused(self):
        for bad in ("shared", "zero"):
            with self.subTest(bad=bad):
                records = [public_record(index) for index in range(8)]
                if bad == "shared":
                    records[0]["peer_key"] = [0x42] * 32
                    records[1]["peer_key"] = [0x42] * 32
                else:
                    records[0]["peer_key"] = [0] * 32
                for path in self.records.glob("*.json"):
                    path.unlink()
                result = self.run_ceremony(
                    [(f"operator-{index}.json", record) for index, record in enumerate(records)]
                )
                self.assert_refused_before_assembly(result)
                self.assertIn("peer_key", result.stderr)

    def test_assembler_refusal_does_not_publish_partial_files(self):
        result = self.run_ceremony(
            [(f"operator-{index}.json", public_record(index)) for index in range(8)],
            fail_assembly=True,
        )
        self.assertEqual(result.returncode, 9, result.stderr)
        self.assertFalse((self.output / "rehearsal-genesis.json").exists())
        self.assertFalse((self.output / "rehearsal-genesis.sha256").exists())

    def test_assembler_cannot_replace_validated_operator_records(self):
        for mutation in (
            "address", "key", "bool-byte", "standby", "member", "authority",
            "echo-validator", "heir",
        ):
            with self.subTest(mutation=mutation):
                records = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
                result = self.run_ceremony(records, mutation=mutation)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertTrue(self.call_log.exists())
                self.assertFalse((self.output / "rehearsal-genesis.json").exists())
                self.assertFalse((self.output / "rehearsal-genesis.sha256").exists())

    def test_assembler_may_reorder_validated_operator_records(self):
        records = [(f"operator-{index}.json", public_record(index)) for index in range(8)]
        result = self.run_ceremony(records, mutation="reorder")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_publish_failure_never_leaves_an_old_digest_for_new_genesis(self):
        spec = importlib.util.spec_from_file_location(
            "rehearsal_ceremony", REPOSITORY / "ops/rehearsal/genesis_rehearsal.py"
        )
        ceremony = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ceremony)
        for fail_at in (1, 2):
            with self.subTest(fail_at=fail_at):
                self.output.mkdir(exist_ok=True)
                genesis = self.output / "rehearsal-genesis.json"
                digest = self.output / "rehearsal-genesis.sha256"
                genesis.write_bytes(b"old genesis")
                digest.write_bytes(b"old digest")
                replace = os.replace
                calls = 0

                def fail_replace(source, destination):
                    nonlocal calls
                    calls += 1
                    if calls == fail_at:
                        raise OSError("injected rename failure")
                    replace(source, destination)

                with mock.patch.object(ceremony.os, "replace", side_effect=fail_replace):
                    with self.assertRaises(OSError):
                        ceremony.publish(self.output, b"new genesis")
                self.assertFalse(digest.exists())
                self.assertEqual(genesis.read_bytes(), b"old genesis" if fail_at == 1 else b"new genesis")
                self.assertEqual(sorted(path.name for path in self.output.iterdir()), [genesis.name])

    def test_invalid_public_key_shape_is_refused(self):
        records = [public_record(index) for index in range(8)]
        records[3]["registration"]["hcle_commitment"] = [1, 2, 3]
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("32-byte", result.stderr)
        records = [public_record(index) for index in range(8)]
        records[3]["registration"]["lane_key"] = [1] * 129
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("at most 128 bytes", result.stderr)


class LocalTestnetConfigTests(unittest.TestCase):
    """Guard the local compose ceremony and public-service observability."""

    def test_local_ceremony_stamps_genesis_and_publishes_it_atomically(self):
        compose = (REPOSITORY / "ops/testnet-local.yml").read_text(encoding="utf-8")
        ceremony = compose.split("  ceremony:\n", 1)[1].split("  validator1:\n", 1)[0]
        self.assertIn("stamp_ms=$$(date +%s%3N)", ceremony)
        self.assertIn('--timestamp-ms "$$stamp_ms"', ceremony)
        self.assertIn('--out "$$dir/genesis.tmp"', ceremony)
        self.assertIn('mv "$$dir/genesis.tmp" "$$dir/genesis.json"', ceremony)

    def test_local_services_probe_their_own_endpoints(self):
        compose = (REPOSITORY / "ops/testnet-local.yml").read_text(encoding="utf-8")
        faucet = compose.split("  faucet:\n", 1)[1].split("  indexer:\n", 1)[0]
        indexer = compose.split("  indexer:\n", 1)[1].split("  prometheus:\n", 1)[0]
        self.assertIn("http://127.0.0.1:18600/health", faucet)
        self.assertIn("http://127.0.0.1:18700/health", indexer)
        self.assertIn("--state-file=/home/budlum/data/faucet-state.json", faucet)

    def test_local_prometheus_scrapes_faucet_metrics(self):
        prometheus = (REPOSITORY / "ops/monitoring/testnet-local-prometheus.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('targets: ["faucet:18600"]', prometheus)
        self.assertIn("metrics_path: /metrics", prometheus)


if __name__ == "__main__":
    unittest.main(verbosity=2)
