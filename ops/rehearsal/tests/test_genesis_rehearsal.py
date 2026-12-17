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
    Path(os.environ["BUD_TEST_CALLS"]).write_text(
        json.dumps(
            {
                "args": args,
                "staged_names": [path.name for path in paths],
                "staged_records": records,
            }
        ),
        encoding="utf-8",
    )
    for record in records:
        if set(record) - {"peer_key"} != {"validator", "registration"}:
            raise SystemExit("staged record contains non-public metadata")

    genesis = {
        field: template[field]
        for field in (
            "chain_id", "allocations", "block_reward", "base_fee", "gas_schedule",
            "timestamp", "bud_tokenomics",
        )
    }
    genesis["timestamp"] = int(option("--timestamp-ms"))
    genesis["validators"] = [record["validator"] for record in records]
    genesis["validator_consensus_keys"] = [
        {"validator": record["validator"], "registration": record["registration"]}
        for record in records
    ]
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
        genesis["validator_consensus_keys"][0]["registration"]["vrf_public_key"][0] = True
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
            "vrf_public_key": [byte] * 32,
            "bls_public_key": [byte] * 96,
            "pop_signature": [byte] * 48,
            "lane_key": [byte] * 56,
        },
        "moniker": f"operator-{index}",
    }


class GenesisRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        shutil.copyfile(TEMPLATE, self.root / "config/ceremony-rehearsal-template.json")
        self.records = self.root / "records"
        self.records.mkdir()
        self.output = self.root / "output"
        self.fake_bud = self.root / "fake-bud"
        self.fake_bud.write_text(FAKE_BUD, encoding="utf-8")
        self.fake_bud.chmod(0o755)
        self.call_log = self.root / "bud-calls.json"

    def run_ceremony(self, records, fail_assembly=False, mutation=None):
        for filename, record in records:
            (self.records / filename).write_text(json.dumps(record), encoding="utf-8")
        env = os.environ.copy()
        env["BUD_BIN"] = str(self.fake_bud)
        env["BUD_TEST_CALLS"] = str(self.call_log)
        if fail_assembly:
            env["BUD_TEST_FAIL"] = "1"
        if mutation:
            env["BUD_TEST_MUTATION"] = mutation
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.records), str(self.output)],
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
        self.assertNotIn("moniker", genesis_text)
        self.assertNotIn("class", genesis_text)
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
        for mutation in ("address", "key", "bool-byte"):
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
        records[3]["registration"]["lane_key"] = [1, 2, 3]
        result = self.run_ceremony(
            [(f"operator-{index}.json", record) for index, record in enumerate(records)]
        )
        self.assert_refused_before_assembly(result)
        self.assertIn("56-byte", result.stderr)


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
