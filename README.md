# Diamond local Windows agent monitor

A local Python application with an HTML dashboard, Windows process scanner, policy simulator, and SQLite audit history. It identifies likely AI coding agents from executable names or install paths and shows visible descendants.

## Run

1. Install Python 3.10 or newer and make sure `python` works in Command Prompt or PowerShell.
2. From this folder, run `python .\diamond_server.py` or `powershell -NoProfile -ExecutionPolicy Bypass -File .\start-diamond.ps1`.
3. Open [http://127.0.0.1:47831](http://127.0.0.1:47831).

The policy CLI and database setup use Python's standard library; they require no pip packages:

```powershell
python .\shield.py db-status
python -m unittest discover -s tests -v
```

The first CLI command creates `shield.db` in this folder and imports existing entries from `shield-audit.jsonl` idempotently. SQLite stores the active policy snapshot, session records, and hash-linked audit events. The JSONL file remains as a readable audit export. The database is local and ignored by Git.

The monitor server uses only Python's standard library and Windows Tool Help APIs. It binds to loopback and does not require administrator privileges.

## Backend endpoints

- `GET /api/health` returns local service status.
- `GET /api/processes` returns a process snapshot and likely agent matches.
- `GET /api/policy` returns the active policy.
- `GET /api/audit` returns up to 100 recent local audit events.
- `POST /api/check` records a policy simulation for a file path or network hostname.
- `POST /api/demo/intent-check` records one predefined intent-versus-behavior scenario; it performs no file or network operation.
- `GET /api/implementation/status` reports local Codex CLI availability and task status.
- `POST /api/implementation/run` starts a read-only answer/draft task or a workspace-write coding task in this Diamond folder.

## Current setup status

- Python 3.10+ and its built-in SQLite module are sufficient; there are no third-party dependencies.
- The process inventory is a point-in-time snapshot. Executable-name/path matches are candidates, not proof of agent identity.
- Policy checks are simulations. They do not block filesystem or network activity from other applications.

The dashboard is plain HTML, CSS, and JavaScript served by the Python process. It refreshes on demand with **Scan now**.

The dashboard includes three demos: create/open a small website in the configured write workspace, simulate an allowed and denied file check, and scan for supported AI coding tools. The process scan can identify likely Codex, Claude Code, Gemini CLI, Cursor, Windsurf, Cline, Roo Code, and Continue processes when their executable names or install paths match. It cannot verify identity or contain them.

## Implementation and developer tools

- **Codex implementation agent** connects to the installed, signed-in Codex CLI. “Ask / draft” answers requests such as writing an email in a read-only sandbox. “Implement in Diamond” runs a coding request in this project folder with Codex's workspace-write sandbox. The sample task adds a dark-mode toggle to the demo website. A separate button creates a reusable Markdown brief for another coding agent.
- The integration uses the signed-in Codex account, not a browser API key. Usage follows that account's current allowance and limits; it is not an unlimited free API. Install Codex and run `codex login` if Diamond reports that the CLI is unavailable or signed out.
- **Developer tools** include a JSON formatter/validator, Unicode-safe Base64 converter, and SHA-256 hasher for pasted text or a chosen file. These run in the browser.
- **Conversation archive** imports ChatGPT-style `conversations.json` exports and Diamond archives into this browser, then exports a portable Diamond JSON archive. Messages remain in browser local storage. Codex account history is not automatically fetched, and the archive cannot import conversations into another Codex or ChatGPT account.

The page layout adapts to narrow and wide browser windows. Conversation archives can contain private material; imported data is stored in the current browser profile, so only move exported files using a destination you trust.

The dashboard styling follows the Diamond presentation's dark and orange visual direction. Its process sphere uses the real point-in-time process scan; the event timeline and demo risk signal use recorded policy decisions. Neither is evidence that an external agent was blocked by Diamond.

The intent comparison demo uses a fixed project-only task and four predefined observed actions. It shows when policy permits or denies an action and flags actions outside that sample intent. It is a deterministic simulator, not semantic intent recognition or runtime interception.

## Scope

Diamond's process monitor and policy checks are observe-only simulations. They do not contain independently launched agents and are not a hypervisor, kernel monitor, or OS enforcement system. The implementation action separately launches the signed-in Codex CLI, limited to the Diamond project folder by Codex's workspace-write sandbox. Process ancestry is a point-in-time snapshot, and Windows may hide image paths for processes the current user cannot inspect. The scanner does not collect command-line arguments, process memory, file contents, or secrets.

## Useful Command Prompt commands

```cmd
cd /d %USERPROFILE%\Documents\CodexNoida
python --version
python -m unittest discover -s tests -v
python shield.py db-status
python diamond_server.py
```

While the server is running, open `http://127.0.0.1:47831`. Press `Ctrl+C` in the terminal to stop it.

