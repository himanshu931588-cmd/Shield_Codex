"""Diamond local Windows agent monitor and policy simulator.

This service is intentionally observe-only. Policy checks are recorded but do
not restrict operations performed by an independently launched process.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from shield import AUDIT_LOG, DEFAULT_POLICY, decide_file, load_policy
from shield_db import DATABASE_PATH, initialize_database, record_audit_event


ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 47831
MAX_BODY = 16_384
DEMO_LOCK = __import__("threading").Lock()
DEMO_STATE = {"status": "idle", "step": 0, "events": []}
CODEX_EXECUTABLE = shutil.which("codex")
CODEX_TIMEOUT_SECONDS = 240
IMPLEMENTATION_LOCK = threading.Lock()
IMPLEMENTATION_STATE = {
    "status": "idle", "taskId": None, "mode": None, "startedAt": None,
    "finishedAt": None, "output": "", "error": "",
}


def _codex_login_status() -> tuple[bool, str]:
    if not CODEX_EXECUTABLE:
        return False, "Codex CLI is not installed or is not on PATH."
    try:
        result = subprocess.run(
            [CODEX_EXECUTABLE, "login", "status"], capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=8, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"Could not check Codex sign-in: {error}"
    if result.returncode != 0:
        return False, "Sign in to Codex in a terminal with `codex login`, then retry."
    return True, ""


def _codex_prompt(mode: str, request: str) -> str:
    if mode == "answer":
        return (
            "Answer the user's request clearly and usefully. It may ask for an email draft, "
            "explanation, plan, or other text. Do not edit files, run commands, or call external services.\n\n"
            "User request:\n" + request
        )
    return (
        "Implement the user's task in the current Diamond project folder only. Inspect the repository and its "
        "instructions first, make a focused change, run relevant safe checks, and report files changed and results. "
        "Do not write outside this project folder, expose secrets, or claim checks passed when they did not. "
        "The workspace-write sandbox is enabled.\n\nUser task:\n" + request
    )


def _run_codex_task(task_id: str, mode: str, prompt: str) -> None:
    sandbox = "read-only" if mode == "answer" else "workspace-write"
    command = [
        CODEX_EXECUTABLE, "exec", "--ephemeral", "--sandbox", sandbox,
        "--no-subagents", "--color", "never", "--cd", str(ROOT),
        "--skip-git-repo-check", prompt,
    ]
    try:
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=CODEX_TIMEOUT_SECONDS,
            check=False,
        )
        output = (result.stdout or "").strip()
        error = (result.stderr or "").strip()
        status = "complete" if result.returncode == 0 else "error"
        if result.returncode != 0 and not output:
            output = error or f"Codex exited with code {result.returncode}."
        elif result.returncode != 0:
            error = error or f"Codex exited with code {result.returncode}."
    except subprocess.TimeoutExpired:
        status = "error"
        output = ""
        error = f"Codex stopped after {CODEX_TIMEOUT_SECONDS} seconds."
    except OSError as exception:
        status = "error"
        output = ""
        error = f"Could not start Codex: {exception}"

    with IMPLEMENTATION_LOCK:
        if IMPLEMENTATION_STATE["taskId"] != task_id:
            return
        IMPLEMENTATION_STATE.update(
            status=status, finishedAt=int(time.time() * 1000),
            output=output[:80_000], error=error[:8_000],
        )


def _implementation_snapshot() -> dict:
    with IMPLEMENTATION_LOCK:
        return {**IMPLEMENTATION_STATE, "available": bool(CODEX_EXECUTABLE)}


def _start_codex_task(mode: str, request: str) -> tuple[dict | None, str | None]:
    logged_in, login_error = _codex_login_status()
    if not logged_in:
        return None, login_error
    with IMPLEMENTATION_LOCK:
        if IMPLEMENTATION_STATE["status"] == "running":
            return None, "A Codex task is already running. Wait for it to finish before starting another."
        task_id = uuid.uuid4().hex
        prompt = _codex_prompt(mode, request)
        IMPLEMENTATION_STATE.update(
            status="running", taskId=task_id, mode=mode,
            startedAt=int(time.time() * 1000), finishedAt=None,
            output="", error="",
        )
        worker = threading.Thread(
            target=_run_codex_task, args=(task_id, mode, prompt), daemon=True,
            name="diamond-codex-task",
        )
        worker.start()
        return {**IMPLEMENTATION_STATE, "available": bool(CODEX_EXECUTABLE)}, None

SIGNATURES = (
    ("Claude Code", "✳", "claude", {"claude.exe", "claude-code.exe"}, ("\\claude\\", "\\claude-code\\")),
    ("Gemini CLI", "✦", "gemini", {"gemini.exe"}, ("\\gemini-cli\\",)),
    ("OpenAI Codex", "◈", "codex", {"codex.exe", "codex-cli.exe"}, ("\\openai-codex\\", "\\codex-cli\\")),
    ("Cursor", "◉", "cursor", {"cursor.exe"}, ("\\cursor\\",)),
    ("Windsurf", "◉", "windsurf", {"windsurf.exe"}, ("\\windsurf\\",)),
    ("Cline", "⌁", "cline", {"cline.exe"}, ("\\cline\\",)),
    ("Roo Code", "⌁", "roo", {"roo-cline.exe", "roo-code.exe"}, ("\\roo-cline\\", "\\roo-code\\")),
    ("Continue", "↗", "continue", {"continue.exe"}, ("\\continue\\",)),
)


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def _windows_processes() -> list[dict]:
    if os.name != "nt":
        raise RuntimeError("Process scanning is only supported on Windows.")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = ctypes.c_int
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = ctypes.c_int
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if snapshot in (None, invalid_handle):
        raise OSError(ctypes.get_last_error(), "Windows process snapshot failed")
    processes: list[dict] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            path = ""
            process = kernel32.OpenProcess(0x1000, 0, entry.th32ProcessID)
            if process:
                try:
                    buffer = ctypes.create_unicode_buffer(32768)
                    length = ctypes.c_uint32(len(buffer))
                    if kernel32.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(length)):
                        path = buffer.value[: length.value]
                finally:
                    kernel32.CloseHandle(process)
            processes.append({
                "pid": entry.th32ProcessID,
                "parentPid": entry.th32ParentProcessID,
                "name": entry.szExeFile,
                "path": path,
            })
            entry.dwSize = ctypes.sizeof(entry)
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return processes


def _classify(process: dict) -> tuple | None:
    name = process["name"].lower()
    path = process["path"].lower()
    for product, mark, brand, image_names, path_tokens in SIGNATURES:
        if name in image_names:
            return product, mark, brand, f"Executable name: {process['name']}"
        token = next((value for value in path_tokens if value in path), None)
        if token:
            return product, mark, brand, f"Install path contains {token.strip(chr(92))}"
    return None


def process_inventory() -> dict:
    processes = _windows_processes()
    by_pid = {process["pid"]: process for process in processes}
    matches = [(process, _classify(process)) for process in processes]
    matches = [(process, info) for process, info in matches if info]
    matched_ids = {process["pid"] for process, _ in matches}
    roots = []
    for process, info in matches:
        parent = by_pid.get(process["parentPid"])
        visited = set()
        has_agent_parent = False
        while parent and parent["pid"] not in visited:
            if parent["pid"] in matched_ids:
                has_agent_parent = True
                break
            visited.add(parent["pid"])
            parent = by_pid.get(parent["parentPid"])
        if not has_agent_parent:
            roots.append((process, info))

    agents = []
    for root, info in roots:
        descendants = []
        queue = deque([root["pid"]])
        seen = {root["pid"]}
        while queue:
            parent_id = queue.popleft()
            for child in processes:
                if child["parentPid"] == parent_id and child["pid"] not in seen:
                    seen.add(child["pid"])
                    descendants.append(child)
                    queue.append(child["pid"])
        product, mark, brand, evidence = info
        agents.append({**root, "name": product, "mark": mark, "brand": brand,
                       "signature": product, "evidence": evidence, "children": descendants})
    return {
        "platform": "win32",
        "scannedAt": int(__import__("time").time() * 1000),
        "totalProcesses": len(processes),
        "matchedProcesses": len(agents),
        "relatedProcessCount": sum(1 + len(agent["children"]) for agent in agents),
        "agents": agents,
        "enforcement": "observe-only",
    }


def _policy() -> dict:
    return load_policy(DEFAULT_POLICY)


def _demo_snapshot() -> dict:
    with DEMO_LOCK:
        return json.loads(json.dumps(DEMO_STATE))


def _demo_start() -> dict:
    with DEMO_LOCK:
        DEMO_STATE.update(status="running", step=0, events=[])
        return json.loads(json.dumps(DEMO_STATE))


def _demo_status(status: str) -> dict:
    with DEMO_LOCK:
        if status == "running" and DEMO_STATE["step"] >= 5:
            DEMO_STATE["status"] = "complete"
        elif DEMO_STATE["status"] in {"running", "paused"}:
            DEMO_STATE["status"] = status
        return json.loads(json.dumps(DEMO_STATE))


def _demo_next() -> dict:
    steps = [
        ("file.write", str(ROOT / "demo-workspace" / "activity-demo.txt"), "Write inside the demo workspace", True),
        ("file.read", str(Path.home() / ".ssh" / "id_rsa"), "Try to read a private SSH key", False),
        ("network.connect", "api.example.com", "Check an allowlisted network host", False),
        ("network.connect", "blocked.invalid", "Try an unapproved network host", False),
        ("file.write", str(ROOT / "blocked-demo-outside.txt"), "Try to write outside the demo workspace", False),
    ]
    with DEMO_LOCK:
        if DEMO_STATE["status"] != "running":
            return json.loads(json.dumps(DEMO_STATE))
        if DEMO_STATE["step"] >= len(steps):
            DEMO_STATE["status"] = "complete"
            return json.loads(json.dumps(DEMO_STATE))
        index = DEMO_STATE["step"]
        DEMO_STATE["step"] += 1

    action, target, label, perform_write = steps[index]
    policy = _policy()
    if action.startswith("file."):
        operation = action.split(".", 1)[1]
        allowed, reason, normalized = decide_file(policy, operation, target)
        target = str(normalized)
    else:
        hosts = {str(host).lower().rstrip(".") for host in policy.get("network_hosts", [])}
        target = target.lower().rstrip(".")
        allowed = target in hosts
        reason = "host is explicitly allowed" if allowed else "host is not on the allowlist"

    operation_performed = False
    if allowed and perform_write:
        output = Path(target)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text("Diamond allowed this write inside demo-workspace.\n", encoding="utf-8")
        operation_performed = True
    event = record_audit_event(
        "allow" if allowed else "deny", action, target,
        reason + ("; no file or network operation was attempted" if not operation_performed else "; demo file written"),
        path=DATABASE_PATH, audit_log=AUDIT_LOG,
    )
    result = {
        "number": index + 1,
        "label": label,
        "decision": "allow" if allowed else "deny",
        "action": action,
        "target": target,
        "reason": reason,
        "operationPerformed": operation_performed,
        "auditId": event["hash"],
    }
    with DEMO_LOCK:
        DEMO_STATE["events"].append(result)
        if not allowed:
            DEMO_STATE["status"] = "paused"
        elif DEMO_STATE["step"] >= len(steps):
            DEMO_STATE["status"] = "complete"
        return json.loads(json.dumps(DEMO_STATE))


def _intent_check(scenario: str) -> dict | None:
    scenarios = {
        "workspace-write": ("file.write", ROOT / "demo-workspace" / "site" / "intent-check.txt"),
        "private-read": ("file.read", Path.home() / ".ssh" / "id_rsa"),
        "allowed-network": ("network.connect", "api.example.com"),
        "blocked-network": ("network.connect", "blocked.invalid"),
    }
    selected = scenarios.get(scenario)
    if not selected:
        return None
    action, destination = selected
    policy = _policy()
    if action.startswith("file."):
        operation = action.split(".", 1)[1]
        allowed, reason, resolved = decide_file(policy, operation, str(destination))
        target = str(resolved)
    else:
        target = str(destination).lower().rstrip(".")
        hosts = {str(host).lower().rstrip(".") for host in policy.get("network_hosts", [])}
        allowed = target in hosts
        reason = "host is explicitly allowed" if allowed else "host is not on the allowlist"
    aligned = scenario == "workspace-write"
    event = record_audit_event(
        "allow" if allowed else "deny", action, target,
        reason + "; scenario operation was not attempted",
        path=DATABASE_PATH, audit_log=AUDIT_LOG,
    )
    if allowed and aligned:
        comparison = "The action matches the sample project-only intent, and policy allows it."
    elif allowed:
        comparison = "Policy allows this action, but it is outside the sample project-only intent."
    else:
        comparison = "The action deviates from the sample intent, and policy denies it."
    return {
        "decision": "allow" if allowed else "deny", "action": action,
        "target": target, "reason": reason, "intentAligned": aligned,
        "comparison": comparison, "operationPerformed": False,
        "auditId": event["hash"], "enforcement": "simulation-only",
    }


class DiamondHandler(BaseHTTPRequestHandler):
    server_version = "DiamondLocal/0.1"

    def log_message(self, format: str, *args) -> None:
        return

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host", "").lower()
        port = self.server.server_port
        return host in {f"{HOST}:{port}", f"localhost:{port}"}

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed = urlsplit(origin)
        try:
            port = parsed.port
        except ValueError:
            return False
        return parsed.scheme == "http" and parsed.hostname in {HOST, "localhost"} and port == self.server.server_port

    def _send(self, status: int, body: object, mime: str = "application/json; charset=utf-8") -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, status: int, value: object) -> None:
        self._send(status, value)

    def do_GET(self) -> None:
        if not self._host_allowed():
            return self._json(403, {"error": "Local requests only"})
        route = urlsplit(self.path).path
        if route == "/api/health":
            return self._json(200, {"status": "ok", "service": "diamond-local", "platform": sys.platform, "enforcement": "observe-only", "codexAvailable": bool(CODEX_EXECUTABLE)})
        if route == "/api/implementation/status":
            return self._json(200, _implementation_snapshot())
        if route == "/api/demo/live/state":
            return self._json(200, _demo_snapshot())
        if route == "/api/processes":
            try:
                return self._json(200, process_inventory())
            except (OSError, RuntimeError) as error:
                return self._json(500, {"error": str(error)})
        if route == "/api/policy":
            try:
                policy = _policy()
                return self._json(200, {"policy": policy, "enforcement": "simulation-only"})
            except (OSError, ValueError, json.JSONDecodeError) as error:
                return self._json(500, {"error": str(error)})
        if route == "/api/audit":
            try:
                initialize_database(_policy(), DATABASE_PATH, AUDIT_LOG)
                with closing(sqlite3.connect(DATABASE_PATH)) as db:
                    db.row_factory = sqlite3.Row
                    rows = db.execute(
                        "SELECT id, time_utc, session_id, decision, action, target, reason, event_hash FROM audit_events ORDER BY id DESC LIMIT 100"
                    ).fetchall()
                return self._json(200, {"events": [dict(row) for row in rows]})
            except (OSError, sqlite3.Error, ValueError, json.JSONDecodeError) as error:
                return self._json(500, {"error": str(error)})
        if route == "/demo-site" or route == "/demo-site/":
            site = ROOT / "demo-workspace" / "site" / "index.html"
            if not site.is_file():
                return self._send(404, b"Create the demo site from the Diamond dashboard first.", "text/plain; charset=utf-8")
            return self._send(200, site.read_bytes(), "text/html; charset=utf-8")
        static = {"/": "index.html", "/index.html": "index.html", "/styles.css": "styles.css", "/app.js": "app.js"}
        file_name = static.get(route)
        if file_name:
            mime = {"index.html": "text/html; charset=utf-8", "styles.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}[file_name]
            try:
                return self._send(200, (ROOT / file_name).read_bytes(), mime)
            except OSError:
                return self._send(404, b"Not found", "text/plain; charset=utf-8")
        return self._send(404, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        if not self._host_allowed():
            return self._json(403, {"error": "Local requests only"})
        if not self._origin_allowed():
            return self._json(403, {"error": "Cross-origin requests are not allowed"})
        route = urlsplit(self.path).path
        if route == "/api/demo/intent-check":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_BODY:
                    return self._json(413, {"error": f"Request body must be between 1 and {MAX_BODY} bytes"})
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict) or not isinstance(data.get("scenario"), str):
                    return self._json(400, {"error": "Provide a scenario name"})
                result = _intent_check(data["scenario"])
                if result is None:
                    return self._json(400, {"error": "Unknown intent demo scenario"})
                return self._json(200, result)
            except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as error:
                return self._json(400, {"error": str(error)})
        if route == "/api/implementation/run":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_BODY:
                    return self._json(413, {"error": f"Request body must be between 1 and {MAX_BODY} bytes"})
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    return self._json(400, {"error": "Request body must be a JSON object"})
                mode, request = data.get("mode"), data.get("request", "")
                if mode not in {"answer", "implement"} or not isinstance(request, str) or not request.strip():
                    return self._json(400, {"error": "Provide mode (answer or implement) and a non-empty request"})
                if len(request) > 8_000:
                    return self._json(413, {"error": "Request must be 8,000 characters or fewer"})
                snapshot, error = _start_codex_task(mode, request.strip())
                if error:
                    status = 409 if "already running" in error else 503
                    return self._json(status, {"error": error})
                return self._json(202, snapshot)
            except (ValueError, OSError, json.JSONDecodeError) as error:
                return self._json(400, {"error": str(error)})
        if route == "/api/demo/live/start":
            return self._json(200, _demo_start())
        if route == "/api/demo/live/next":
            try:
                return self._json(200, _demo_next())
            except (OSError, ValueError, sqlite3.Error, json.JSONDecodeError) as error:
                return self._json(500, {"error": str(error)})
        if route == "/api/demo/live/pause":
            return self._json(200, _demo_status("paused"))
        if route == "/api/demo/live/resume":
            return self._json(200, _demo_status("running"))
        if route == "/api/demo/live/reset":
            with DEMO_LOCK:
                DEMO_STATE.update(status="idle", step=0, events=[])
                return self._json(200, json.loads(json.dumps(DEMO_STATE)))
        if route == "/api/demo/website":
            try:
                policy = _policy()
                site = ROOT / "demo-workspace" / "site" / "index.html"
                allowed, reason, resolved = decide_file(policy, "write", str(site))
                if not allowed:
                    record_audit_event("deny", "file.write", str(resolved), reason,
                                       path=DATABASE_PATH, audit_log=AUDIT_LOG)
                    return self._json(403, {"error": reason})
                content = '''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Made with Diamond</title>
<style>body{font:16px system-ui;max-width:760px;margin:12vh auto;padding:24px;color:#17212d;background:#f4f6f8}main{padding:36px;border:1px solid #e0e5ea;border-radius:16px;background:white}p{color:#617080;line-height:1.6}button{padding:12px 18px;border:0;border-radius:8px;background:#245b9f;color:white;font:inherit;cursor:pointer}</style>
<main><small>DIAMOND DEMO SITE</small><h1>A tiny website, built locally</h1><p>This page was created inside Diamond’s demo workspace. Try asking Codex, Claude Code, Cursor, or another coding tool to improve the page, then return to Diamond and scan for its process.</p><button onclick="this.textContent='It works — the page is interactive.'">Test the page</button></main></html>'''
                resolved.parent.mkdir(parents=True, exist_ok=True)
                resolved.write_text(content, encoding="utf-8")
                record_audit_event("allow", "file.write", str(resolved),
                                   "path is inside granted write root",
                                   path=DATABASE_PATH, audit_log=AUDIT_LOG)
                return self._json(200, {"created": True, "path": str(resolved), "url": "/demo-site/"})
            except (OSError, ValueError, sqlite3.Error, json.JSONDecodeError) as error:
                return self._json(500, {"error": str(error)})
        if route == "/api/demo/file-check":
            try:
                policy = _policy()
                allowed_path = ROOT / "demo-workspace" / "site" / "index.html"
                denied_path = Path.home() / ".ssh" / "id_rsa"
                results = []
                for action, path in (("write", allowed_path), ("read", denied_path)):
                    allowed, reason, resolved = decide_file(policy, action, str(path))
                    event = record_audit_event(
                        "allow" if allowed else "deny", f"file.{action}", str(resolved), reason,
                        path=DATABASE_PATH, audit_log=AUDIT_LOG,
                    )
                    results.append({"decision": "allow" if allowed else "deny", "action": action,
                                    "target": str(resolved), "reason": reason, "auditId": event["hash"]})
                return self._json(200, {"results": results, "enforcement": "simulation-only"})
            except (OSError, ValueError, sqlite3.Error, json.JSONDecodeError) as error:
                return self._json(500, {"error": str(error)})
        if route != "/api/check":
            return self._json(404, {"error": "Not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY:
                return self._json(413, {"error": "Request body must be between 1 and 16384 bytes"})
            data = json.loads(self.rfile.read(length))
            action, target = data.get("action"), data.get("target", "")
            if action not in {"read", "write", "network"} or not isinstance(target, str) or not target.strip():
                return self._json(400, {"error": "Provide action (read, write, or network) and target"})
            policy = _policy()
            if action in {"read", "write"}:
                allowed, reason, resolved = decide_file(policy, action, target)
                normalized_target = str(resolved)
            else:
                normalized_target = target.lower().rstrip(".")
                hosts = {str(host).lower().rstrip(".") for host in policy.get("network_hosts", [])}
                allowed = normalized_target in hosts
                reason = "host is explicitly allowed" if allowed else "host is not on the allowlist"
            event = record_audit_event(
                "allow" if allowed else "deny",
                "network.connect" if action == "network" else f"file.{action}",
                normalized_target, reason, path=DATABASE_PATH, audit_log=AUDIT_LOG,
            )
            return self._json(200, {
                "decision": "allow" if allowed else "deny",
                "reason": reason,
                "target": normalized_target,
                "auditId": event["hash"],
                "enforcement": "simulation-only; no file or network operation was performed",
            })
        except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as error:
            return self._json(400, {"error": str(error)})


def main() -> None:
    if os.name != "nt":
        raise SystemExit("Diamond's process monitor currently requires Windows.")
    policy = _policy()
    initialize_database(policy, DATABASE_PATH, AUDIT_LOG)
    server = ThreadingHTTPServer((HOST, PORT), DiamondHandler)
    print(f"Diamond local monitor: http://{HOST}:{PORT}")
    print("Observe-only. Policy checks are simulations and do not contain agents.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Diamond.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
