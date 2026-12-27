import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from unittest.mock import patch

import diamond_server
from shield_db import initialize_database


class DiamondServerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.database = root / "diamond.db"
        self.audit = root / "audit.jsonl"
        self.patches = [
            patch.object(diamond_server, "DATABASE_PATH", self.database),
            patch.object(diamond_server, "AUDIT_LOG", self.audit),
        ]
        for item in self.patches:
            item.start()
        with diamond_server.DEMO_LOCK:
            diamond_server.DEMO_STATE.update(status="idle", step=0, events=[])
        self.policy = diamond_server._policy()
        initialize_database(self.policy, self.database, self.audit)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), diamond_server.DiamondHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        for item in reversed(self.patches):
            item.stop()
        self.temp_dir.cleanup()

    def get_json(self, route):
        with urlopen(self.base_url + route, timeout=5) as response:
            return json.loads(response.read())

    def post_json(self, route, payload):
        request = Request(
            self.base_url + route,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            return json.loads(response.read())

    def test_health_and_policy_endpoints(self):
        self.assertEqual(self.get_json("/api/health")["status"], "ok")
        policy = self.get_json("/api/policy")
        self.assertEqual(policy["policy"]["default"], "deny")
        self.assertEqual(policy["enforcement"], "simulation-only")

    def test_dashboard_assets_are_served(self):
        with urlopen(self.base_url + "/", timeout=5) as response:
            page = response.read().decode()
        with urlopen(self.base_url + "/app.js", timeout=5) as response:
            script = response.read().decode()
        with urlopen(self.base_url + "/styles.css", timeout=5) as response:
            styles = response.read().decode()
        self.assertIn("Diamond", page)
        self.assertIn('id="implementationGoal"', page)
        self.assertIn('id="buildImplementationBtn"', page)
        self.assertIn('id="chatImportFile"', page)
        self.assertIn("policyForm", script)
        self.assertIn("implementationBrief", script)
        self.assertIn("diamond-implementation-brief.md", script)
        self.assertIn("audit-event", styles)
        self.assertIn("@media(max-width:620px)", styles)

    def test_process_scanner_returns_inventory_shape(self):
        snapshot = self.get_json("/api/processes")
        self.assertEqual(snapshot["platform"], "win32")
        self.assertIsInstance(snapshot["agents"], list)
        self.assertEqual(snapshot["enforcement"], "observe-only")

    def test_policy_check_records_allow_and_deny_without_doing_operation(self):
        allowed = self.post_json("/api/check", {"action": "network", "target": "api.example.com"})
        denied = self.post_json("/api/check", {"action": "network", "target": "blocked.invalid"})
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(denied["decision"], "deny")
        self.assertIn("no file or network operation was performed", denied["enforcement"])
        events = self.get_json("/api/audit")["events"]
        self.assertEqual(len(events), 2)

    def test_website_demo_writes_only_inside_demo_workspace(self):
        result = self.post_json("/api/demo/website", {})
        site = Path(result["path"])
        self.assertTrue(result["created"])
        self.assertTrue(site.is_file())
        self.assertEqual(result["url"], "/demo-site/")

    def test_file_demo_reports_allowed_and_denied_results(self):
        result = self.post_json("/api/demo/file-check", {})
        self.assertEqual([row["decision"] for row in result["results"]], ["allow", "deny"])
        self.assertEqual(result["enforcement"], "simulation-only")

    def test_live_walkthrough_blocks_and_pauses_until_resumed(self):
        started = self.post_json("/api/demo/live/start", {})
        self.assertEqual(started["status"], "running")
        first = self.post_json("/api/demo/live/next", {})
        self.assertEqual(first["events"][-1]["decision"], "allow")
        self.assertTrue(first["events"][-1]["operationPerformed"])
        blocked = self.post_json("/api/demo/live/next", {})
        self.assertEqual(blocked["status"], "paused")
        self.assertEqual(blocked["events"][-1]["decision"], "deny")
        self.assertFalse(blocked["events"][-1]["operationPerformed"])
        unchanged = self.post_json("/api/demo/live/next", {})
        self.assertEqual(len(unchanged["events"]), 2)
        resumed = self.post_json("/api/demo/live/resume", {})
        self.assertEqual(resumed["status"], "running")
        next_event = self.post_json("/api/demo/live/next", {})
        self.assertEqual(next_event["events"][-1]["action"], "network.connect")


if __name__ == "__main__":
    unittest.main()
