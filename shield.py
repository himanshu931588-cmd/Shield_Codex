"""Shield demo: a small, deny-by-default policy supervisor.

This is a user-space demonstration, not an OS sandbox or hypervisor. It only
mediates actions routed through this CLI; an agent launched separately can
bypass it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from shield_db import DATABASE_PATH, initialize_database, record_audit_event


ROOT = Path(__file__).resolve().parent
DEFAULT_POLICY = ROOT / "shield-policy.json"
AUDIT_LOG = ROOT / "shield-audit.jsonl"


def load_policy(path: Path) -> dict:
    policy = json.loads(path.read_text(encoding="utf-8"))
    if policy.get("default", "deny") != "deny":
        raise ValueError("Only default-deny policies are supported")
    if not isinstance(policy.get("read_roots", []), list):
        raise ValueError("read_roots must be a list")
    if not isinstance(policy.get("write_roots", []), list):
        raise ValueError("write_roots must be a list")
    if not isinstance(policy.get("network_hosts", []), list):
        raise ValueError("network_hosts must be a list")
    return policy


def resolved_roots(policy: dict, key: str) -> list[Path]:
    roots = []
    for item in policy.get(key, []):
        p = Path(item)
        if not p.is_absolute():
            p = ROOT / p
        roots.append(p.resolve())
    return roots


def under(path: Path, roots: list[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def audit(decision: str, action: str, target: str, reason: str) -> None:
    record_audit_event(
        decision, action, target, reason,
        path=DATABASE_PATH,
        audit_log=AUDIT_LOG,
    )


def decide_file(policy: dict, action: str, target: str) -> tuple[bool, str, Path]:
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = ROOT / candidate
    resolved = candidate.resolve()
    key = "read_roots" if action == "read" else "write_roots"
    roots = resolved_roots(policy, key)
    if not roots:
        return False, f"no {action} roots granted", resolved
    if not under(resolved, roots):
        return False, f"path is outside granted {action} roots", resolved
    return True, f"path is inside granted {action} root", resolved


def cmd_read(policy: dict, target: str) -> int:
    allowed, reason, path = decide_file(policy, "read", target)
    if allowed and not path.is_file():
        allowed, reason = False, "target is not an existing file"
    audit("allow" if allowed else "deny", "file.read", str(path), reason)
    print(f"{'ALLOW' if allowed else 'DENY'} file.read: {reason}")
    if allowed:
        print(path.read_text(encoding="utf-8", errors="replace"))
    return 0 if allowed else 2


def cmd_write(policy: dict, target: str, content: str) -> int:
    allowed, reason, path = decide_file(policy, "write", target)
    audit("allow" if allowed else "deny", "file.write", str(path), reason)
    print(f"{'ALLOW' if allowed else 'DENY'} file.write: {reason}")
    if allowed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote {len(content)} characters to {path}")
    return 0 if allowed else 2


def cmd_network(policy: dict, host: str) -> int:
    allowed_hosts = {str(h).lower().rstrip(".") for h in policy.get("network_hosts", [])}
    normalized = host.lower().rstrip(".")
    allowed = normalized in allowed_hosts
    reason = "host is explicitly allowed" if allowed else "host is not on the allowlist"
    audit("allow" if allowed else "deny", "network.connect", normalized, reason)
    print(f"{'ALLOW' if allowed else 'DENY'} network.connect {normalized}: {reason}")
    print("Demo mode: no network connection was attempted.")
    return 0 if allowed else 2


def cmd_demo(policy: dict) -> int:
    print("Shield policy demo (mediated actions only)\n")
    sample = ROOT / "demo-notes.txt"
    sample.write_text("Project notes: this file is inside the demo workspace.\n", encoding="utf-8")
    print("1) Read a file inside the granted workspace:")
    cmd_read(policy, "demo-notes.txt")
    print("\n2) Try to read a host credential file:")
    cmd_read(policy, str(Path.home() / ".ssh" / "id_rsa"))
    print("\n3) Try an unapproved network destination:")
    cmd_network(policy, "example-attacker.invalid")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Shield deny-by-default supervisor demo")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("show-policy")
    sub.add_parser("demo")
    read = sub.add_parser("read")
    read.add_argument("path")
    write = sub.add_parser("write")
    write.add_argument("path")
    write.add_argument("content")
    net = sub.add_parser("network")
    net.add_argument("host")
    sub.add_parser("db-status", help="show local SQLite database counts")
    args = parser.parse_args()

    try:
        policy = load_policy(args.policy)
        counts = initialize_database(policy, DATABASE_PATH, AUDIT_LOG)
        if args.command == "show-policy":
            print(json.dumps(policy, indent=2))
            return 0
        if args.command == "db-status":
            print(f"Database: {DATABASE_PATH}")
            print(f"Policies: {counts['policies']}")
            print(f"Sessions: {counts['sessions']}")
            print(f"Audit events: {counts['audit_events']}")
            return 0
        if args.command == "demo":
            return cmd_demo(policy)
        if args.command == "read":
            return cmd_read(policy, args.path)
        if args.command == "write":
            return cmd_write(policy, args.path, args.content)
        if args.command == "network":
            return cmd_network(policy, args.host)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Shield error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
