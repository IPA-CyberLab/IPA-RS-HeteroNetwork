#!/usr/bin/env python3

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "prepare_database_ha", HERE / "prepare-database-ha.py")
PREPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREPARE)


class DatabaseHaPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix="database-ha-test-"))
        self.key = self.temp / "id_ed25519"
        self.key.write_text("inert test key\n")
        self.key.chmod(0o600)
        self.work = self.temp / "work"

    def tearDown(self):
        shutil.rmtree(self.temp)

    def test_renders_recovered_members_and_dcs_voter_privately(self):
        result = PREPARE.prepare(self.work, self.key)
        self.assertEqual(result, {
            "result": "prepared",
            "postgres_members": ["example-node-4e3d5", "example-node-f5c1b", "example-node-88d3b"],
            "postgres_dcs_only": [],
        })
        inventory = json.loads((self.work / "inventory.json").read_text())
        groups = inventory["all"]["children"]
        self.assertEqual(groups["postgres_members"]["hosts"]["example-node-88d3b"]["postgres_name"], "db-b")
        self.assertNotIn("name", groups["postgres_members"]["hosts"]["example-node-88d3b"])
        self.assertEqual(groups["postgres_members"]["hosts"]["example-node-f5c1b"]["postgres_name"], "db-e")
        self.assertEqual(groups["postgres_members"]["hosts"]["example-node-4e3d5"]["postgres_name"], "db-h")
        self.assertEqual(groups["enrollment_issuer"]["hosts"]["example-node-4e3d5"]["vpn_ip"],
                         "10.250.0.10")
        for name in ("inventory.json", "known_hosts"):
            self.assertEqual((self.work / name).stat().st_mode & 0o777, 0o600)

    def test_rejects_broad_ssh_key_permissions_before_staging(self):
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            PREPARE.prepare(self.work, self.key)
        self.assertFalse(self.work.exists())


if __name__ == "__main__":
    unittest.main()
