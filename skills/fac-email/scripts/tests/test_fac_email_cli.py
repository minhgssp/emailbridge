#!/usr/bin/env python3
"""Zero-mock smoke and security tests for fac_email_cli.py using live loopback HTTP."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

SCRIPT_DIR = Path(__file__).resolve().parent.parent
CLI_PATH = SCRIPT_DIR / "fac_email_cli.py"
REPO_ROOT = SCRIPT_DIR.parents[2]
LAB_CLI_PATH = REPO_ROOT / "cli" / "fac_email_cli.py"

_SPEC = importlib.util.spec_from_file_location("fac_email_cli", CLI_PATH)
assert _SPEC and _SPEC.loader
fac_cli = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fac_cli)


class _MockBridgeHandler(http.server.BaseHTTPRequestHandler):
    token_expected = "eb_ai_test_secret_token_value_123456"
    interactive_token_expected = "eb_ai_int_secret_token_value_999999"
    requests_log: list[tuple[str, str, Any, dict[str, str]]] = []
    digest_line_count = 2
    health_mode = "normal"
    needs_reauth: list[str] = []
    partial_remote_stats = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, payload: Any) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> Any:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        return json.loads(raw) if raw else None

    def _authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        return auth in {
            f"Bearer {self.token_expected}",
            f"Bearer {self.interactive_token_expected}",
        }

    def do_GET(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if not self._authorized():
            self._send_json(401, {"error": f"unauthorized {auth}"})
            return
        self.requests_log.append(("GET", self.path, None, {}))
        if self.path == "/api/v1/ops/capabilities":
            self._send_json(
                200,
                {
                    "api_version": "v1",
                    "schema_version": 4,
                    "phase": "v4.3a",
                    "commands": ["capabilities", "doctor"],
                    "limits": {"max_draft_attachments": 5},
                },
            )
            return
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "kill_switch_mode": self.health_mode,
                    "accounts_total": 2,
                    "needs_reauth_accounts": self.needs_reauth,
                    "oldest_sync_age_secs": 42,
                    "last_backup_age_secs": 120,
                    "pending_ops_count": 0,
                },
            )
            return
        if self.path == "/api/v1/accounts":
            self._send_json(
                200,
                [{"account_id": "acc-1", "email": "demo@example.com", "oauth_mode": "testing_7d", "sync_status": "active"}],
            )
            return
        if self.path.startswith("/api/v1/threads?"):
            self._send_json(
                200,
                {"items": [{"thread_pk": 11, "subject": "Bao gia solar"}], "next_cursor": "100:11", "total_approx": 1},
            )
            return
        if self.path == "/api/v1/threads/11":
            self._send_json(
                200,
                {
                    "thread": {"thread_pk": 11, "subject": "Bao gia solar"},
                    "messages": [
                        {
                            "from_addr": "sender@example.com",
                            "reply_to_addr": "reply-team@example.com",
                            "latest_text": "Xin gui bao gia som.",
                        }
                    ],
                    "attachments": [
                        {
                            "attachment_id": 77,
                            "message_pk": 101,
                            "filename": "../../evil/quote.pdf",
                            "mime_type": "application/pdf",
                            "size_bytes": 9,
                            "is_inline": False,
                        }
                    ],
                },
            )
            return
        if self.path.startswith("/api/v1/threads/by-gmail-url?"):
            self._send_json(200, {"thread": {"thread_pk": 11, "subject": "Resolved Thread"}, "messages": [], "attachments": []})
            return
        if self.path == "/api/v1/attachments/77/download":
            raw = b"PDF-BYTES"
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", 'attachment; filename="../../evil/quote.pdf"')
            self.send_header("X-Untrusted-Content", "true")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path.startswith("/api/v1/ops/senders/top?"):
            self._send_json(200, [{"sender_email": "partner@vendor.com", "thread_count": 4}])
            return
        if self.path.startswith("/api/v1/senders/profiles"):
            self._send_json(200, [{"profile_id": "sp-1", "match_kind": "domain", "match_value": "vendor.com", "classification": "vendor"}])
            return
        if self.path == "/api/v1/accounts/acc-1/labels":
            self._send_json(200, [{"gmail_label_id": "Label_1", "name": "VIP", "label_type": "user"}])
            return
        if self.path.startswith("/api/v1/drafts?"):
            self._send_json(200, [{"approval_id": "apr-1", "status": "pending_ceo", "subject": "S1"}])
            return
        if self.path == "/api/v1/drafts/apr-1":
            self._send_json(200, {"approval_id": "apr-1", "status": "pending_ceo", "body_format": "markdown"})
            return
        if self.path.startswith("/api/v1/ops/audit-log?"):
            self._send_json(200, [{"action_id": 1, "command": "draft-create", "status": "ok"}])
            return
        if self.path.startswith("/api/v1/ops/feedback?"):
            self._send_json(200, [{"item_kind": "draft", "id": "apr-0", "account_id": "acc-1", "title": "Old draft", "ceo_review_status": "rejected", "ceo_feedback_note": "Keep concise", "updated_at": 1800000000}])
            return
        if self.path.startswith("/api/v1/ops/send-policies/active"):
            self._send_json(
                200,
                {
                    "chat_confirm_enabled": True,
                    "account_max_per_hour": 30,
                    "chat_confirm_max_per_hour": 5,
                    "rules": [
                        {
                            "rule_id": "rule-wl-1",
                            "account_id": "acc-1",
                            "rule_kind": "whitelist_domain",
                            "pattern_or_slug": "partner.com",
                            "locked_to": [],
                            "max_per_hour": 30,
                            "max_per_day": 50,
                            "enabled": True,
                            "created_by_ceo": "ceo@tailscale.net",
                            "created_at": 1800000000,
                            "updated_at": 1800000000,
                        }
                    ],
                },
            )
            return
        if self.path == "/api/v1/ops/stats":
            accounts = [
                {
                    "account_id": "acc-1",
                    "email": "demo@example.com",
                    "oauth_mode": "testing_7d",
                    "sync_status": "needs_reauth" if self.needs_reauth else "active",
                    "synced_messages_count": 100,
                    "synced_threads_count": 80,
                    "unread_threads_count": 20,
                    "synced_raw_size_bytes": 1048576,
                    "synced_text_size_bytes": 65536,
                    "remote_messages_total": 200,
                    "remote_threads_total": 150,
                }
            ]
            totals = {
                "synced_messages_count": 100,
                "synced_threads_count": 80,
                "unread_threads_count": 20,
                "remote_messages_total": 200 if not self.partial_remote_stats else 50,
                "remote_threads_total": 150 if not self.partial_remote_stats else 40,
                "remote_accounts_known": 1 if not self.partial_remote_stats else 0,
                "synced_raw_size_bytes": 1048576,
                "synced_text_size_bytes": 65536,
                "trash_proposed_threads": 2,
                "trash_proposed_raw_size_bytes": 4096,
                "knowledge_labeled_threads": 5,
            }
            if self.partial_remote_stats:
                accounts.append(
                    {
                        "account_id": "acc-2",
                        "email": "other@example.com",
                        "oauth_mode": "testing_7d",
                        "sync_status": "active",
                        "synced_messages_count": 500,
                        "synced_threads_count": 400,
                        "unread_threads_count": 10,
                        "synced_raw_size_bytes": 2097152,
                        "synced_text_size_bytes": 131072,
                        "remote_messages_total": None,
                        "remote_threads_total": None,
                    }
                )
                totals["synced_messages_count"] = 600
                totals["remote_accounts_known"] = 1
                totals["remote_messages_total"] = 200
            self._send_json(
                200,
                {
                    "accounts": accounts,
                    "totals": totals,
                    "storage": {
                        "db_file_bytes": 1048576,
                        "wal_file_bytes": 4096,
                        "shm_file_bytes": 32768,
                        "total_sqlite_bytes": 1085440,
                        "sqlite_logical_bytes": 1048576,
                        "sqlite_freelist_bytes": 0,
                    },
                },
            )
            return
        if self.path.startswith("/api/v1/ops/sec-digest"):
            self._send_json(
                200,
                {
                    "lines": [f"line-{i}" for i in range(self.digest_line_count)],
                    "reauth_alerts": list(self.needs_reauth),
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:  # noqa: N802
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        body = self._read_json_body()
        self.requests_log.append(("PATCH", self.path, body, {}))
        if self.path == "/api/v1/threads/11/ai-note":
            self._send_json(200, {"thread_pk": 11, "updated": True, "echo": body})
            return
        if self.path == "/api/v1/accounts/acc-1/labels/Label_1":
            self._send_json(200, {"gmail_label_id": "Label_1", "name": body.get("name"), "label_type": "user"})
            return
        if self.path == "/api/v1/drafts/apr-1":
            self._send_json(200, {"approval_id": "apr-1", "status": "pending_ceo", "echo": body})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        body = self._read_json_body()
        self.requests_log.append(("PUT", self.path, body, {}))
        if self.path == "/api/v1/senders/profiles":
            self._send_json(200, {"profile_id": "sp-1", "echo": body})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        ct = self.headers.get("Content-Type", "")
        if self.path == "/api/v1/drafts/attachments" and ct.startswith("multipart/form-data"):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length)
            self.requests_log.append(("POST", self.path, {"multipart_len": len(raw)}, {"Content-Type": ct}))
            self._send_json(200, {"upload_id": "up-1", "filename": "attach.txt", "size_bytes": len(raw)})
            return
        body = self._read_json_body()
        hdrs = {"Idempotency-Key": self.headers.get("Idempotency-Key", "")}
        self.requests_log.append(("POST", self.path, body, hdrs))
        if self.path == "/api/v1/ops/stats/refresh":
            self._send_json(
                200,
                {
                    "accounts": [
                        {
                            "account_id": "acc-1",
                            "email": "demo@example.com",
                            "oauth_mode": "testing_7d",
                            "sync_status": "active",
                            "synced_messages_count": 100,
                            "synced_threads_count": 80,
                            "unread_threads_count": 20,
                            "synced_raw_size_bytes": 1048576,
                            "synced_text_size_bytes": 65536,
                            "remote_messages_total": 200,
                            "remote_threads_total": 150,
                        }
                    ],
                    "totals": {
                        "synced_messages_count": 100,
                        "synced_threads_count": 80,
                        "unread_threads_count": 20,
                        "remote_messages_total": 200,
                        "remote_threads_total": 150,
                        "remote_accounts_known": 1,
                        "synced_raw_size_bytes": 1048576,
                        "synced_text_size_bytes": 65536,
                        "trash_proposed_threads": 2,
                        "trash_proposed_raw_size_bytes": 4096,
                        "knowledge_labeled_threads": 5,
                    },
                    "storage": {
                        "db_file_bytes": 1048576,
                        "wal_file_bytes": 4096,
                        "shm_file_bytes": 32768,
                        "total_sqlite_bytes": 1085440,
                        "sqlite_logical_bytes": 1048576,
                        "sqlite_freelist_bytes": 0,
                    },
                },
            )
            return
        if self.path == "/api/v1/drafts":
            self._send_json(200, {"approval_id": "apr-1", "status": "pending_ceo", "echo": body})
            return
        if self.path == "/api/v1/drafts/apr-1/dismiss":
            self._send_json(200, {"dismissed": 1, "echo": body})
            return
        if self.path == "/api/v1/drafts/apr-1/policy-check":
            self._send_json(
                200,
                {
                    "approval_id": "apr-1",
                    "account_id": "acc-1",
                    "status": "pending_ceo",
                    "content_sha256": "abc123sha",
                    "updated_at": 1800000000,
                    "eligibility": {
                        "whitelist_eligible": True,
                        "matching_rule_ids": ["rule-wl-1"],
                        "unmatched_recipients": [],
                        "chat_confirm_eligible": True,
                        "chat_confirm_blocked_reason": None,
                        "account_hourly_remaining": 29,
                        "chat_confirm_hourly_remaining": 5,
                    },
                },
            )
            return
        if self.path == "/api/v1/drafts/apr-1/policy-send":
            route = body.get("policy_route")
            if route == "chat_confirm_standard" and auth != f"Bearer {self.interactive_token_expected}":
                self._send_json(403, {"error": "non_interactive_denied: chat_confirm_standard requires AI_INTERACTIVE_TOKEN"})
                return
            self._send_json(
                200,
                {
                    "approval_id": "apr-1",
                    "gmail_sent_msg_id": "sent-mock-1",
                    "sent_at": 1800000010,
                    "echo_route": route,
                    "echo_auth": auth,
                },
            )
            return
        if self.path == "/api/v1/threads/ai-triage-batch":
            self._send_json(200, {"updated": len(body.get("items", []))})
            return
        if self.path == "/api/v1/accounts/acc-1/labels":
            self._send_json(200, {"gmail_label_id": "Label_1", "name": body.get("name"), "label_type": "user"})
            return
        if self.path == "/api/v1/threads/11/labels":
            self._send_json(
                403,
                {"error": "forbidden", "nested": {"leaked_header": f"Bearer {self.token_expected}"}},
            )
            return
        if self.path == "/api/v1/accounts/acc-1/sync":
            self._send_json(423, {"error": "kill_switch_full_freeze"})
            return
        if self.path == "/api/v1/accounts/acc-409/sync":
            self._send_json(409, {"error": "conflict"})
            return
        if self.path == "/api/v1/accounts/acc-422/sync":
            self._send_json(422, {"error": "validation_failed"})
            return
        if self.path == "/api/v1/accounts/acc-429/sync":
            self._send_json(429, {"error": "rate_limited"})
            return
        if self.path == "/api/v1/accounts/acc-503/sync":
            self._send_json(503, {"error": "upstream_unavailable"})
            return
        self._send_json(404, {"error": "not_found"})


@pytest.fixture()
def loopback_server():
    _MockBridgeHandler.requests_log = []
    _MockBridgeHandler.digest_line_count = 2
    _MockBridgeHandler.health_mode = "normal"
    _MockBridgeHandler.needs_reauth = []
    _MockBridgeHandler.partial_remote_stats = False
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockBridgeHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", _MockBridgeHandler
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _invoke_inproc(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    tmp_path: Path,
    *,
    env_overrides: dict[str, str | None] | None = None,
    use_state_dir: bool = True,
) -> tuple[int, str, str]:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))
    monkeypatch.setenv("EMAILBRIDGE_OFFICE_AUTODETECT", "0")
    monkeypatch.setenv("AI_AGENT_TOKEN", _MockBridgeHandler.token_expected)
    monkeypatch.delenv("EMAILBRIDGE_URL", raising=False)
    monkeypatch.delenv("EMAILBRIDGE_SOCKET", raising=False)
    monkeypatch.delenv("EMAILBRIDGE_OUTPUT", raising=False)
    if use_state_dir:
        monkeypatch.setenv("EMAILBRIDGE_STATE_DIR", str(tmp_path / "state"))
    else:
        monkeypatch.delenv("EMAILBRIDGE_STATE_DIR", raising=False)
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                monkeypatch.delenv(k, raising=False)
            else:
                monkeypatch.setenv(k, v)
    rc = fac_cli.main(["--telemetry-office", str(tmp_path), *args])
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_subprocess_help_and_mcp_env_and_redaction(loopback_server: Any, tmp_path: Path) -> None:
    base_url, _ = loopback_server
    env = os.environ.copy()
    env["HOME"] = str(tmp_path)
    env["USERPROFILE"] = str(tmp_path)
    env["XDG_STATE_HOME"] = str(tmp_path / "xdg_state")
    env["EMAILBRIDGE_STATE_DIR"] = str(tmp_path / "state")
    env["EMAILBRIDGE_OFFICE_AUTODETECT"] = "0"
    env.pop("EMAILBRIDGE_URL", None)
    env.pop("AI_AGENT_TOKEN", None)

    help_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--telemetry-office", str(tmp_path), "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    assert help_res.returncode == 0
    assert "doctor" in help_res.stdout and "draft-create" in help_res.stdout
    assert not (tmp_path / "reports" / "cli_telemetry.jsonl").exists()

    cfg_dir = tmp_path / ".gemini" / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / ".mcp.env").write_text(
        f'EMAILBRIDGE_URL="{base_url}"\nAI_AGENT_TOKEN="{_MockBridgeHandler.token_expected}"\n',
        encoding="utf-8",
    )

    doc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--telemetry-office", str(tmp_path), "--json", "doctor"],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    assert doc.returncode == 0, doc.stderr
    assert json.loads(doc.stdout)["accounts_total"] == 2

    denied = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--telemetry-office",
            str(tmp_path),
            "label",
            "--thread",
            "11",
            "--op",
            "add_label",
            "--label-id",
            "SENT",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )
    assert denied.returncode == 1
    assert json.loads(denied.stderr)["error"]["status"] == 403
    assert _MockBridgeHandler.token_expected not in denied.stderr
    assert "[REDACTED]" in denied.stderr


def test_read_write_ai_triage_dry_run_and_bounds(
    loopback_server: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, handler = loopback_server

    rc, out, err = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "doctor"], tmp_path)
    assert rc == 0, err
    assert json.loads(out)["kill_switch_mode"] == "normal"

    rc_acc, out_acc, err_acc = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "accounts"], tmp_path)
    assert rc_acc == 0, err_acc
    assert json.loads(out_acc)[0]["account_id"] == "acc-1"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "search", "--query", "solar"], tmp_path)
    assert rc == 0 and json.loads(out)["total_approx"] == 1

    rc_flt, out_flt, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "search", "--proposed", "trash"], tmp_path
    )
    assert rc_flt == 0 and json.loads(out_flt)["total_approx"] == 1
    assert any("proposed_action=trash" in path for m, path, _, _ in handler.requests_log if m == "GET")

    rc_note, out_note, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "search", "--note-prefix", "[Tri thức"], tmp_path
    )
    assert rc_note == 0 and json.loads(out_note)["total_approx"] == 1

    rc_st, out_st, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "stats"], tmp_path)
    assert rc_st == 0 and json.loads(out_st)["totals"]["synced_messages_count"] == 100

    rc_stp, out_stp, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "stats"], tmp_path)
    assert rc_stp == 0 and "SQLite" in out_stp and "50.0%" in out_stp

    handler.partial_remote_stats = True
    rc_part, out_part, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "stats"], tmp_path)
    assert rc_part == 0 and "1/2 hòm có tổng Gmail" in out_part and "TỔNG HỆ THỐNG | thư: 600 (" in out_part
    handler.partial_remote_stats = False

    rc_ref, out_ref, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "stats", "--refresh"], tmp_path
    )
    assert rc_ref == 0 and json.loads(out_ref)["totals"]["remote_messages_total"] == 200
    assert any(m == "POST" and path == "/api/v1/ops/stats/refresh" for m, path, _, _ in handler.requests_log)

    handler.requests_log.clear()
    rc_dry_st, out_dry_st, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--dry-run", "stats", "--refresh"], tmp_path
    )
    assert rc_dry_st == 0 and json.loads(out_dry_st)["dry_run"] is True and handler.requests_log == []

    rc, out, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "triage", "--cursor", "90:5", "--limit", "3"], tmp_path
    )
    assert rc == 0 and json.loads(out)["count"] == 1
    assert any("cursor=90%3A5" in path for m, path, _, _ in handler.requests_log if m == "GET")

    rc_bad_triage, _, err_bad_triage = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "triage", "--limit", "4"], tmp_path
    )
    assert rc_bad_triage == 1
    e_tr = json.loads(err_bad_triage)["error"]
    assert e_tr["code"] == "validation_error" and "error_hint" in e_tr

    rc_bad_args, _, err_bad_args = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "search"], tmp_path
    )
    assert rc_bad_args == 1
    e_arg = json.loads(err_bad_args)["error"]
    assert e_arg["code"] == "invalid_arguments" and "error_hint" in e_arg

    rc_patch, out_patch, err_patch = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "ai-triage", "--thread", "11", "--priority", "P1", "--proposed", "archive", "--note", "ok"],
        tmp_path,
    )
    assert rc_patch == 0, err_patch
    assert json.loads(out_patch)["echo"]["ai_priority"] == "P1"

    handler.requests_log.clear()
    for cmd_args in (
        ["--base-url", base_url, "--dry-run", "sync", "--account", "acc-1"],
        ["--base-url", base_url, "--dry-run", "ai-triage", "--thread", "11", "--priority", "P2", "--proposed", "none"],
        ["--base-url", base_url, "--dry-run", "label", "--thread", "11", "--op", "add_label", "--label-id", "LBL_1"],
    ):
        r_dry, o_dry, _ = _invoke_inproc(monkeypatch, capsys, cmd_args, tmp_path)
        assert r_dry == 0 and json.loads(o_dry)["dry_run"] is True
    assert handler.requests_log == []

    handler.digest_line_count = 40
    handler.needs_reauth = ["demo@gmail.com oauth_mode=testing_7d (weekly re-auth window)"]
    r_info, o_info, e_info = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "sec-digest", "--max-lines", "30"], tmp_path
    )
    assert r_info == 0
    assert "[SEC_ALERT]" not in e_info
    info_payload = json.loads(o_info)
    assert "silent_failure_guard" not in info_payload
    assert info_payload["reauth_alerts"] == handler.needs_reauth

    handler.needs_reauth = ["test@gmail.com"]
    r_dig, o_dig, e_dig = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "sec-digest", "--max-lines", "30"], tmp_path)
    assert r_dig == 0 and len(o_dig.strip().splitlines()) <= 30
    assert "[SEC_ALERT]" in e_dig and "/sec" in e_dig

    handler.health_mode = "read_only"
    r_doc_warn, o_doc_warn, e_doc_warn = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "doctor"], tmp_path
    )
    assert r_doc_warn == 0
    assert json.loads(o_doc_warn)["silent_failure_guard"]["triggered"] is True
    assert "[SEC_ALERT]" in e_doc_warn

    r_dig_bad, _, e_dig_bad = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "sec-digest", "--max-lines", "31"], tmp_path
    )
    assert r_dig_bad == 1 and json.loads(e_dig_bad)["error"]["code"] == "validation_error"


def test_draft_sliding_dedup_cc_and_idempotency(
    loopback_server: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, handler = loopback_server
    body_file = tmp_path / "body.txt"
    body_file.write_text("Noi dung tra loi chuan.", encoding="utf-8")

    rc1, out1, err1 = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "draft-create", "--account", "acc-1", "--thread", "11", "--subject", "S1", "--body-file", str(body_file)],
        tmp_path,
    )
    assert rc1 == 0, err1
    assert json.loads(out1)["echo"]["to_addrs"] == ["reply-team@example.com"]
    assert handler.requests_log[-1][3]["Idempotency-Key"]

    rc2, _, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "draft-create", "--account", "acc-1", "--thread", "11", "--subject", "S1", "--cc", "ceo@example.com", "--body-file", str(body_file)],
        tmp_path,
    )
    assert rc2 == 0

    rc_dup, _, err_dup = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "draft-create", "--account", "acc-1", "--thread", "11", "--subject", "S1", "--body-file", str(body_file)],
        tmp_path,
    )
    assert rc_dup == 1 and json.loads(err_dup)["error"]["code"] == "duplicate_draft_blocked"


def test_transport_error_hints_per_cmd_breaker_and_xdg(
    loopback_server: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, _ = loopback_server

    rc_http, _, err_http = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", "http://example-host.ts.net:7840", "doctor"], tmp_path
    )
    assert rc_http == 1 and json.loads(err_http)["error"]["code"] == "insecure_transport"

    rc_v6, _, err_v6 = _invoke_inproc(monkeypatch, capsys, ["--base-url", "http://[::1]:1", "doctor"], tmp_path)
    assert rc_v6 == 1 and json.loads(err_v6)["error"]["code"] != "insecure_transport"

    rc_miss, _, err_miss = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "doctor"], tmp_path, env_overrides={"AI_AGENT_TOKEN": None}
    )
    assert rc_miss == 1 and json.loads(err_miss)["error"]["code"] == "missing_token"

    # Reset doctor after intentional doctor failures before verifying 4xx vs 5xx breaker rules.
    _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--reset-retry-guard", "--approval-ref", "CEO-01", "doctor"], tmp_path
    )

    # Client/policy 409, 422, 429 MUST NOT trip the circuit breaker (MAX_FIX_ROUNDS counts ONLY 5xx & transport/protocol errors).
    for acct, status in (("acc-409", 409), ("acc-422", 422), ("acc-429", 429)):
        r_s, _, e_s = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "sync", "--account", acct], tmp_path)
        assert r_s == 1
        err_obj = json.loads(e_s)["error"]
        assert err_obj["status"] == status and "error_hint" in err_obj

    # Verify breaker is NOT tripped yet: sync still hits server (returns 423, not retry_circuit_breaker).
    r_not_tripped, _, e_not_tripped = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "sync", "--account", "acc-1"], tmp_path
    )
    assert r_not_tripped == 1 and json.loads(e_not_tripped)["error"]["status"] == 423

    # Now 3 consecutive 503 failures MUST trip the circuit breaker on 'sync'.
    for _ in range(3):
        r_503, _, e_503 = _invoke_inproc(
            monkeypatch, capsys, ["--base-url", base_url, "sync", "--account", "acc-503"], tmp_path
        )
        assert r_503 == 1 and json.loads(e_503)["error"]["status"] == 503

    # Sync is now tripped at 3 failures; verify doctor STILL works (per-command isolation!)
    # and verify doctor success does NOT clear sync's tripped breaker.
    r_doc_ok, _, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "doctor"], tmp_path)
    assert r_doc_ok == 0

    rc_trip, _, err_trip = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "sync", "--account", "acc-1"], tmp_path)
    assert rc_trip == 1 and json.loads(err_trip)["error"]["code"] == "retry_circuit_breaker"

    rc_no_ref, _, err_no_ref = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--reset-retry-guard", "sync", "--account", "acc-1"], tmp_path)
    assert rc_no_ref == 1 and json.loads(err_no_ref)["error"]["code"] == "approval_ref_required"

    rc_reused, _, err_reused = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--reset-retry-guard", "--approval-ref", "CEO-01", "sync", "--account", "acc-1"], tmp_path
    )
    assert rc_reused == 1 and json.loads(err_reused)["error"]["code"] == "approval_ref_reused"

    rc_dry_reset, _, err_dry_reset = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--reset-retry-guard", "--approval-ref", "CEO-02", "--dry-run", "sync", "--account", "acc-1"],
        tmp_path,
    )
    assert rc_dry_reset == 1 and json.loads(err_dry_reset)["error"]["code"] == "retry_circuit_breaker"

    rc_real_reset, _, err_real_reset = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--reset-retry-guard", "--approval-ref", "CEO-02", "sync", "--account", "acc-1"],
        tmp_path,
    )
    assert rc_real_reset == 1 and json.loads(err_real_reset)["error"]["status"] == 423

    # Corrupt retry_guard.json must fail closed rather than silently wiping circuit breaker state
    corrupt_dir = tmp_path / "corrupt_state"
    corrupt_dir.mkdir(parents=True, exist_ok=True)
    (corrupt_dir / "retry_guard.json").write_text("{invalid json", encoding="utf-8")
    rc_corrupt, _, err_corrupt = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "doctor"],
        tmp_path,
        env_overrides={"EMAILBRIDGE_STATE_DIR": str(corrupt_dir)},
    )
    assert rc_corrupt == 1 and json.loads(err_corrupt)["error"]["code"] == "corrupt_state_file"

    tel_file = tmp_path / "reports" / "cli_telemetry.jsonl"
    assert tel_file.is_file()
    rows = [json.loads(line) for line in tel_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(r["cmd"] == "doctor" and r["exit_code"] == 0 for r in rows)
    assert rows[-1]["error_code"] == "corrupt_state_file" and rows[-1]["exit_code"] == 1
    assert _MockBridgeHandler.token_expected not in tel_file.read_text(encoding="utf-8")

    # Verify 3x network_error/socket_error against dead port still records into XDG state dir with 0700.
    rc_xdg, _, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "sync", "--account", "acc-503"],
        tmp_path,
        use_state_dir=False,
    )
    assert rc_xdg == 1
    xdg_guard = tmp_path / "xdg_state" / "fac_email" / "retry_guard.json"
    assert xdg_guard.is_file()
    if os.name == "posix" and hasattr(os, "getuid"):
        assert stat.S_IMODE(os.lstat(xdg_guard.parent).st_mode) == 0o700


def test_tdd_v43a_08_extended_cli_commands_attachments_and_output_env(
    loopback_server: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, handler = loopback_server

    # 1. capabilities + EMAILBRIDGE_OUTPUT=json
    rc, out, err = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "capabilities"],
        tmp_path,
        env_overrides={"EMAILBRIDGE_OUTPUT": "json"},
    )
    assert rc == 0, err
    assert json.loads(out)["phase"] == "v4.3a"

    # 2. --lang en stats formatting + search extended filters + triage --needs-triage
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--lang", "en", "stats"], tmp_path)
    assert rc == 0 and "SYSTEM TOTAL" in out

    rc, out, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "search", "--needs-triage", "--category", "action", "--domain", "partner.com", "--review-status", "unreviewed"],
        tmp_path,
    )
    assert rc == 0 and json.loads(out)["total_approx"] == 1
    assert any("needs_triage=true" in p and "triage_category=action" in p for m, p, _, _ in handler.requests_log if m == "GET")

    rc, out, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "triage", "--needs-triage", "--limit", "3"], tmp_path
    )
    assert rc == 0 and json.loads(out)["count"] == 1

    # 3. thread-read + resolve-url + attachment-list + attachment-get (sanitized path + no-overwrite + untrusted_content)
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "thread-read", "--thread", "11"], tmp_path)
    assert rc == 0 and json.loads(out)["thread"]["thread_pk"] == 11

    rc, out, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "resolve-url", "--url", "https://mail.google.com/mail/u/0/#inbox/FMfcgz123"], tmp_path
    )
    assert rc == 0 and json.loads(out)["thread"]["subject"] == "Resolved Thread"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "attachment-list", "--thread", "11"], tmp_path)
    assert rc == 0 and json.loads(out)["count"] == 1

    dl_dir = tmp_path / "dl"
    rc, out, err = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "attachment-get", "--attachment", "77", "--out-dir", str(dl_dir)], tmp_path
    )
    assert rc == 0, err
    dl_json = json.loads(out)
    assert dl_json["untrusted_content"] is True
    assert dl_json["filename"] == "quote.pdf"
    assert Path(dl_json["saved_path"]).resolve().parent == dl_dir.resolve()
    assert Path(dl_json["saved_path"]).read_bytes() == b"PDF-BYTES"

    rc_ow, _, err_ow = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "attachment-get", "--attachment", "77", "--out-dir", str(dl_dir)], tmp_path
    )
    assert rc_ow == 1 and json.loads(err_ow)["error"]["code"] == "file_exists"

    rc_force, _, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "attachment-get", "--attachment", "77", "--out-dir", str(dl_dir), "--force"], tmp_path
    )
    assert rc_force == 0

    # 4. sender-stats, sender-profile-list/set, ai-triage (rich), ai-triage-batch
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "sender-stats", "--domain", "vendor.com"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["sender_email"] == "partner@vendor.com"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "sender-profile-list", "--account", "acc-1"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["classification"] == "vendor"

    rc, out, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "sender-profile-set", "--account", "acc-1", "--match-kind", "domain", "--match-value", "vendor.com", "--classification", "vip"],
        tmp_path,
    )
    assert rc == 0 and json.loads(out)["echo"]["classification"] == "vip"

    rc, out, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "ai-triage", "--thread", "11", "--priority", "P0", "--proposed", "none", "--category", "action", "--summary", "Urgent reply", "--confidence", "95"],
        tmp_path,
    )
    assert rc == 0 and json.loads(out)["echo"]["triage_category"] == "action"

    batch_file = tmp_path / "batch.json"
    batch_file.write_text(json.dumps([{"thread_pk": 11, "proposed_action": "archive", "triage_category": "knowledge"}]), encoding="utf-8")
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "ai-triage-batch", "--file", str(batch_file)], tmp_path)
    assert rc == 0 and json.loads(out)["updated"] == 1

    # 5. label-list / label-create / label-rename
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "label-list", "--account", "acc-1"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["gmail_label_id"] == "Label_1"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "label-create", "--account", "acc-1", "--name", "Projects"], tmp_path)
    assert rc == 0 and json.loads(out)["name"] == "Projects"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "label-rename", "--account", "acc-1", "--label-id", "Label_1", "--name", "Priority_VIP"], tmp_path)
    assert rc == 0 and json.loads(out)["name"] == "Priority_VIP"

    # 6. draft-attach + draft-create (markdown + attach + reply_all) + draft-list/get/update/dismiss
    att_src = tmp_path / "attach.txt"
    att_src.write_text("Attachment content", encoding="utf-8")
    rc, out, err = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "draft-attach", "--account", "acc-1", "--file", str(att_src)], tmp_path
    )
    assert rc == 0, err
    assert json.loads(out)["upload_id"] == "up-1"

    md_body = tmp_path / "reply.md"
    md_body.write_text("# Status\n- Item **one**", encoding="utf-8")
    rc, out, err = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--json", "draft-create", "--account", "acc-1", "--thread", "11", "--subject", "Re: Status", "--body-file", str(md_body), "--format", "markdown", "--attach", "up-1", "--draft-kind", "reply_all"],
        tmp_path,
    )
    assert rc == 0, err
    echo_d = json.loads(out)["echo"]
    assert echo_d["body_format"] == "markdown" and echo_d["attachment_upload_ids"] == ["up-1"] and echo_d["draft_kind"] == "reply_all"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "draft-list", "--status", "pending_ceo"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["approval_id"] == "apr-1"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "draft-get", "--approval-id", "apr-1"], tmp_path)
    assert rc == 0 and json.loads(out)["body_format"] == "markdown"

    rc, out, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "draft-update", "--approval-id", "apr-1", "--subject", "Re: Updated", "--clear-attachments"], tmp_path
    )
    assert rc == 0 and json.loads(out)["echo"]["attachment_upload_ids"] == []

    rc, out, _ = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "draft-dismiss", "--approval-id", "apr-1", "--note", "No longer needed"], tmp_path
    )
    assert rc == 0 and json.loads(out)["dismissed"] == 1

    # 7. audit-log + feedback-list + --dry-run coverage
    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "audit-log", "--actor", "ai_agent"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["command"] == "draft-create"

    rc, out, _ = _invoke_inproc(monkeypatch, capsys, ["--base-url", base_url, "--json", "feedback-list"], tmp_path)
    assert rc == 0 and json.loads(out)[0]["ceo_feedback_note"] == "Keep concise"

    handler.requests_log.clear()
    for dry_args in (
        ["--base-url", base_url, "--dry-run", "sender-profile-set", "--account", "acc-1", "--match-kind", "domain", "--match-value", "x.com", "--classification", "vip"],
        ["--base-url", base_url, "--dry-run", "ai-triage-batch", "--file", str(batch_file)],
        ["--base-url", base_url, "--dry-run", "label-create", "--account", "acc-1", "--name", "TestLbl"],
        ["--base-url", base_url, "--dry-run", "label-rename", "--account", "acc-1", "--label-id", "Label_1", "--name", "TestLbl2"],
        ["--base-url", base_url, "--dry-run", "draft-attach", "--account", "acc-1", "--file", str(att_src)],
        ["--base-url", base_url, "--dry-run", "draft-update", "--approval-id", "apr-1", "--subject", "X"],
        ["--base-url", base_url, "--dry-run", "draft-dismiss", "--approval-id", "apr-1"],
    ):
        r_d, o_d, _ = _invoke_inproc(monkeypatch, capsys, dry_args, tmp_path)
        assert r_d == 0 and json.loads(o_d)["dry_run"] is True
    assert handler.requests_log == []


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX not supported on this OS")
def test_unix_socket_precedence_error_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, _, err = _invoke_inproc(monkeypatch, capsys, ["--socket", str(tmp_path / "missing.sock"), "doctor"], tmp_path)
    assert rc == 1 and json.loads(err)["error"]["code"] == "socket_error"


def test_sha256_parity_with_email_agent_lab_cli() -> None:
    if not LAB_CLI_PATH.is_file():
        pytest.skip("Standalone white-box skill package without Email_Agent_Lab monorepo")
    assert hashlib.sha256(CLI_PATH.read_bytes()).hexdigest() == hashlib.sha256(LAB_CLI_PATH.read_bytes()).hexdigest()


def test_v43b_policy_cli_and_dual_token_routing(
    loopback_server: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_url, handler = loopback_server
    handler.requests_log.clear()

    # 1. policy-list + policy-check + dry-run validation
    rc, out, err = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "policy-list", "--account", "acc-1"], tmp_path
    )
    assert rc == 0, err
    assert json.loads(out)["account_max_per_hour"] == 30

    rc, out, err = _invoke_inproc(
        monkeypatch, capsys, ["--base-url", base_url, "--json", "policy-check", "--approval-id", "apr-1"], tmp_path
    )
    assert rc == 0, err
    assert json.loads(out)["content_sha256"] == "abc123sha"

    # scheduled_profile without --rule-id / --cycle-key -> validation_error
    rc_bad, _, err_bad = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "draft-send", "--approval-id", "apr-1", "--route", "scheduled_profile"],
        tmp_path,
    )
    assert rc_bad == 1 and json.loads(err_bad)["error"]["code"] == "validation_error"

    # chat_confirm_standard without --expected-sha256 -> validation_error
    rc_bad2, _, err_bad2 = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "draft-send", "--approval-id", "apr-1", "--route", "chat_confirm_standard"],
        tmp_path,
    )
    assert rc_bad2 == 1 and json.loads(err_bad2)["error"]["code"] == "validation_error"

    # dry-run draft-send makes zero HTTP calls
    handler.requests_log.clear()
    rc_dry, out_dry, _ = _invoke_inproc(
        monkeypatch,
        capsys,
        [
            "--base-url",
            base_url,
            "--dry-run",
            "draft-send",
            "--approval-id",
            "apr-1",
            "--route",
            "scheduled_profile",
            "--rule-id",
            "r1",
            "--cycle-key",
            "2026-W50",
        ],
        tmp_path,
    )
    assert rc_dry == 0 and json.loads(out_dry)["dry_run"] is True and handler.requests_log == []

    # 2. --token-role interactive fails closed if AI_INTERACTIVE_TOKEN is absent
    rc_miss, _, err_miss = _invoke_inproc(
        monkeypatch,
        capsys,
        ["--base-url", base_url, "--token-role", "interactive", "doctor"],
        tmp_path,
        env_overrides={"AI_INTERACTIVE_TOKEN": None},
    )
    assert rc_miss == 1 and json.loads(err_miss)["error"]["code"] == "missing_token"

    # 3. Dual-token send + redaction check: background gets 403, interactive succeeds 200 and secret is scrubbed
    rc_bg, _, err_bg = _invoke_inproc(
        monkeypatch,
        capsys,
        [
            "--base-url",
            base_url,
            "--token-role",
            "background",
            "draft-send",
            "--approval-id",
            "apr-1",
            "--route",
            "chat_confirm_standard",
            "--expected-sha256",
            "abc123sha",
        ],
        tmp_path,
        env_overrides={
            "AI_BACKGROUND_TOKEN": handler.token_expected,
            "AI_INTERACTIVE_TOKEN": handler.interactive_token_expected,
        },
    )
    assert rc_bg == 1 and json.loads(err_bg)["error"]["status"] == 403

    rc_int, out_int, err_int = _invoke_inproc(
        monkeypatch,
        capsys,
        [
            "--base-url",
            base_url,
            "--json",
            "--token-role",
            "interactive",
            "draft-send",
            "--approval-id",
            "apr-1",
            "--route",
            "chat_confirm_standard",
            "--expected-sha256",
            "abc123sha",
        ],
        tmp_path,
        env_overrides={
            "AI_BACKGROUND_TOKEN": handler.token_expected,
            "AI_INTERACTIVE_TOKEN": handler.interactive_token_expected,
        },
    )
    assert rc_int == 0, err_int
    assert json.loads(out_int)["gmail_sent_msg_id"] == "sent-mock-1"
    assert handler.interactive_token_expected not in out_int
    assert handler.token_expected not in out_int
