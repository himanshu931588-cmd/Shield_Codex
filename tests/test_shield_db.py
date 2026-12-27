import json
import tempfile
import unittest
from pathlib import Path

from shield_db import initialize_database, record_audit_event


class ShieldDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.database = self.root / "shield.db"
        self.audit_log = self.root / "shield-audit.jsonl"
        self.policy = {"name": "test", "default": "deny", "read_roots": ["."]}

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initialization_creates_schema_and_saves_policy(self):
        counts = initialize_database(self.policy, self.database, self.audit_log)
        self.assertTrue(self.database.is_file())
        self.assertEqual(counts, {"policies": 1, "sessions": 0, "audit_events": 0})

    def test_existing_jsonl_is_imported_once(self):
        row = {
            "time_utc": "2026-12-27T10:00:00Z",
            "decision": "deny",
            "action": "file.read",
            "target": "C:/secret.txt",
            "reason": "outside root",
            "previous_hash": "0" * 64,
            "hash": "a" * 64,
        }
        self.audit_log.write_text(json.dumps(row) + "\n", encoding="utf-8")
        first = initialize_database(self.policy, self.database, self.audit_log)
        second = initialize_database(self.policy, self.database, self.audit_log)
        self.assertEqual(first["audit_events"], 1)
        self.assertEqual(second["audit_events"], 1)

    def test_new_audit_events_are_hash_linked_and_exported(self):
        initialize_database(self.policy, self.database, self.audit_log)
        first = record_audit_event(
            "allow", "file.read", "notes.txt", "inside workspace",
            path=self.database, audit_log=self.audit_log,
        )
        second = record_audit_event(
            "deny", "network.connect", "bad.example", "not allowlisted",
            path=self.database, audit_log=self.audit_log,
        )
        self.assertEqual(second["previous_hash"], first["hash"])
        rows = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([row["hash"] for row in rows], [first["hash"], second["hash"]])

    def test_invalid_decision_is_rejected(self):
        initialize_database(self.policy, self.database, self.audit_log)
        with self.assertRaises(ValueError):
            record_audit_event(
                "maybe", "file.read", "x", "invalid",
                path=self.database, audit_log=self.audit_log,
            )


if __name__ == "__main__":
    unittest.main()
