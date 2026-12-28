import json
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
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
        with diamond_server.IMPLEMENTATION_LOCK:
            diamond_server.IMPLEMENTATION_STATE.update(
                status="idle", taskId=None, mode=None, startedAt=None,
                finishedAt=None, output="", error="",
            )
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
        self.assertIn('id="askCodexBtn"', page)
        self.assertIn('id="loadSampleDemoTask"', page)
        self.assertIn('id="processSphere"', page)
        self.assertIn('id="eventTimeline"', page)
        self.assertIn('id="intentAction"', page)
        self.assertIn('id="chatImportFile"', page)
        self.assertIn("policyForm", script)
        self.assertIn("implementationBrief", script)
        self.assertIn("/api/implementation/run", script)
        self.assertIn("/api/demo/intent-check", script)
        self.assertIn("diamond-implementation-brief.md", script)
        self.assertIn("audit-event", styles)
        self.assertIn("@media(max-width:620px)", styles)
        self.assertIn("@media(max-width:980px)", styles)

    def test_codex_runs_use_the_requested_sandbox(self):
        for mode, expected_sandbox in (("answer", "read-only"), ("implement", "workspace-write")):
            task_id = f"test-{mode}"
            with diamond_server.IMPLEMENTATION_LOCK:
                diamond_server.IMPLEMENTATION_STATE.update(
                    status="running", taskId=task_id, mode=mode,
                    startedAt=1, finishedAt=None, output="", error="",
                )
            fake_result = SimpleNamespace(returncode=0, stdout="Task finished", stderr="")
            with patch.object(diamond_server, "CODEX_EXECUTABLE", "codex"), patch.object(
                diamond_server.subprocess, "run", return_value=fake_result
            ) as run:
                diamond_server._run_codex_task(task_id, mode, "Do the task")
            command = run.call_args.args[0]
            sandbox_index = command.index("--sandbox")
            self.assertEqual(command[sandbox_index + 1], expected_sandbox)
            self.assertEqual(diamond_server._implementation_snapshot()["output"], "Task finished")

    def test_implementation_route_returns_mocked_codex_result(self):
        def finish_task(task_id, mode, prompt):
            with diamond_server.IMPLEMENTATION_LOCK:
                diamond_server.IMPLEMENTATION_STATE.update(
                    status="complete", taskId=task_id, mode=mode,
                    finishedAt=int(time.time() * 1000), output="Sample response", error="",
                )

        with patch.object(diamond_server, "CODEX_EXECUTABLE", "codex"), patch.object(
            diamond_server, "_codex_login_status", return_value=(True, "")
        ), patch.object(diamond_server, "_run_codex_task", side_effect=finish_task):
            started = self.post_json("/api/implementation/run", {"mode": "answer", "request": "Draft an email"})
            self.assertEqual(started["mode"], "answer")
            deadline = time.monotonic() + 2
            status = self.get_json("/api/implementation/status")
            while status["status"] == "running" and time.monotonic() < deadline:
                time.sleep(0.01)
                status = self.get_json("/api/implementation/status")
        self.assertEqual(status["status"], "complete")
        self.assertEqual(status["output"], "Sample response")

    def test_intent_demo_compares_policy_and_sample_intent_without_operations(self):
        workspace = self.post_json("/api/demo/intent-check", {"scenario": "workspace-write"})
        private = self.post_json("/api/demo/intent-check", {"scenario": "private-read"})
        allowed_network = self.post_json("/api/demo/intent-check", {"scenario": "allowed-network"})
        self.assertEqual(workspace["decision"], "allow")
        self.assertTrue(workspace["intentAligned"])
        self.assertEqual(private["decision"], "deny")
        self.assertFalse(private["intentAligned"])
        self.assertEqual(allowed_network["decision"], "allow")
        self.assertFalse(allowed_network["intentAligned"])
        self.assertFalse(allowed_network["operationPerformed"])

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
