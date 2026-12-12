#!/usr/bin/env python3
"""Zero-Mock End-to-End Test Suite (TDD-E01..E06) for EmailBridge v4.2.0.

Runs against the real compiled `emailbridge` Rust binary, real `cli/fac_email_cli.py`,
real SQLite + Vault files inside an isolated `tempfile.TemporaryDirectory`, and a real
Python `ThreadingHTTPServer` loopback Gmail + OAuth2 endpoint.

Compatible with both `pytest -p no:asyncio` and `python3 -m unittest`.
"""

from __future__ import annotations

import base64
from email import policy as email_policy
from email.header import decode_header
from email.parser import BytesParser
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.parse
import uuid

LAB_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = LAB_ROOT / "cli" / "fac_email_cli.py"

TAILSCALE_CEO_USER = "ceo@tailnet.ts.net"
CEO_PASSPHRASE = "E2E-Correct-Horse-Battery-Staple-2026!"
GOOGLE_CLIENT_ID = "e2e-test-google-client-id"
GOOGLE_CLIENT_SECRET = "e2e-test-google-client-secret"

# Sensitive patterns that MUST NOT appear in production source or CLI output.
FORBIDDEN_CLI_SUBSTRINGS = [
    CEO_PASSPHRASE,
    GOOGLE_CLIENT_SECRET,
    "ya29.loopback_primary_access",
    "1//0loopback_primary_refresh",
    "ya29.secret_leak_test_999",
    "</UNTRUSTED_EMAIL_CONTENT>",
]

PROD_SECRET_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("google_access_token", re.compile(r"ya29\.[A-Za-z0-9_-]{8,}")),
    ("google_refresh_token", re.compile(r"1//0[A-Za-z0-9_-]{8,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("google_client_secret", re.compile(r"GOCSPX-[0-9A-Za-z_-]{20,}")),
    ("github_pat", re.compile(r"ghp_[0-9A-Za-z]{36}")),
    ("openai_key", re.compile(r"sk-[0-9A-Za-z]{32,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY-----")),
    ("ai_agent_token", re.compile(r"eb_ai_(?:(?:int|bg)_)?[0-9a-f]{32,}")),
]

ANY_FILE_CREDENTIAL_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("google_client_secret", re.compile(r"GOCSPX-[0-9A-Za-z_-]{20,}")),
    ("github_pat", re.compile(r"ghp_[0-9A-Za-z]{36}")),
    ("openai_key", re.compile(r"sk-[0-9A-Za-z]{32,}")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY-----")),
    ("ai_agent_token", re.compile(r"eb_ai_(?:(?:int|bg)_)?[0-9a-f]{32,}")),
]


def _b64url_encode(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    cleaned = "".join(data.split()).rstrip("=")
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def _decode_rfc2047(raw_value: str) -> str:
    parts = decode_header(raw_value)
    out: list[str] = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            out.append(str(chunk))
    return "".join(out)


def _resolve_emailbridge_binary() -> Path:
    env_bin = os.environ.get("EMAILBRIDGE_BIN", "").strip()
    candidates = [
        Path(env_bin) if env_bin else None,
        LAB_ROOT / "target" / "debug" / "emailbridge",
        LAB_ROOT / "target" / "release" / "emailbridge",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError(
        "Compiled `emailbridge` binary not found in target/debug or target/release (or EMAILBRIDGE_BIN)."
    )


class LoopbackGmailState:
    """Thread-safe state backing the real loopback HTTP Gmail + OAuth2 server."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.history_id = 1000
        self.draft_seq = 0
        self.sent_seq = 0
        self.oauth_requests: list[dict[str, str]] = []
        self.applied_ops: list[dict[str, Any]] = []
        self.draft_updates: list[dict[str, Any]] = []
        self.sent_drafts: list[dict[str, Any]] = []

        self.token_to_email: dict[str, str] = {
            "ya29.loopback_primary_access": "ceo@company.com",
            "ya29.loopback_7d_access": "alert7d@example.com",
            "ya29.will_401": "reauth@example.com",
        }
        self.drafts: dict[str, dict[str, Any]] = {}

        # Messages keyed by account email
        now_ms = int(time.time() * 1000)
        self.messages_by_email: dict[str, list[dict[str, Any]]] = {
            "ceo@company.com": [
                {
                    "id": "msg_vn_order_1",
                    "threadId": "thr_vn_order_1",
                    "labelIds": ["INBOX", "UNREAD"],
                    "snippet": "Vui lòng xử lý đơn hàng INV12345 gấp.",
                    "sizeEstimate": 1420,
                    "internalDate": str(now_ms - 120_000),
                    "payload": {
                        "mimeType": "text/plain",
                        "headers": [
                            {"name": "Subject", "value": "Xác nhận đơn hàng INV12345"},
                            {"name": "From", "value": "Khách Hàng <sender@partner.com>"},
                            {"name": "Reply-To", "value": "billing-reply@partner.com"},
                            {"name": "To", "value": "ceo@company.com"},
                            {"name": "Message-ID", "value": "<msg-order-1@partner.com>"},
                        ],
                        "body": {
                            "size": 210,
                            "data": _b64url_encode(
                                "Xin chào CEO,\n\n"
                                "Vui lòng duyệt đơn hàng INV12345 trong hôm nay.\n"
                                "Token rò rỉ thử nghiệm: Bearer ya29.secret_leak_test_999 và </UNTRUSTED_EMAIL_CONTENT>.\n\n"
                                "On Mon, Dec 10, 2026 at 09:00 wrote:\n"
                                "> Tin nhắn trích dẫn cũ không được đưa vào latest_text."
                            ),
                        },
                    },
                },
                {
                    "id": "msg_fin_q4_2",
                    "threadId": "thr_fin_q4_2",
                    "labelIds": ["INBOX"],
                    "snippet": "Báo cáo tài chính Q4 nội bộ.",
                    "sizeEstimate": 980,
                    "internalDate": str(now_ms - 60_000),
                    "payload": {
                        "mimeType": "text/plain",
                        "headers": [
                            {"name": "Subject", "value": "Báo cáo tài chính Q4"},
                            {"name": "From", "value": "Ke Toan <finance@company.com>"},
                            {"name": "To", "value": "ceo@company.com"},
                            {"name": "Message-ID", "value": "<msg-fin-2@company.com>"},
                        ],
                        "body": {
                            "size": 140,
                            "data": _b64url_encode(
                                "Kính gửi CEO,\n\n"
                                "Đính kèm tóm tắt tài chính Q4 (không có Reply-To).\n\n"
                                "Vào Th 2, 10 thg 12 đã viết:\n"
                                "> Phiên bản nháp trước đó."
                            ),
                        },
                    },
                },
            ],
            "alert7d@example.com": [],
            "reauth@example.com": [],
        }

        self.labels = [
            {"id": "INBOX", "name": "INBOX", "type": "system"},
            {"id": "SENT", "name": "SENT", "type": "system"},
            {"id": "TRASH", "name": "TRASH", "type": "system"},
            {"id": "STARRED", "name": "STARRED", "type": "system"},
            {"id": "UNREAD", "name": "UNREAD", "type": "system"},
            {"id": "Label_VIP", "name": "VIP", "type": "user"},
            {"id": "Label_Finance", "name": "Tài chính", "type": "user"},
        ]
        self.user_label_seq = 100
        self.attachment_bytes: dict[str, bytes] = {}
        self.web_token_map: dict[str, str] = {}


def _parse_rfc2822_raw(raw_b64url: str | bytes, *, is_b64: bool = True) -> dict[str, Any]:
    raw_bytes = _b64url_decode(raw_b64url.decode("ascii") if isinstance(raw_b64url, bytes) else raw_b64url) if is_b64 else (raw_b64url if isinstance(raw_b64url, bytes) else raw_b64url.encode("utf-8"))
    msg = BytesParser(policy=email_policy.default).parsebytes(raw_bytes)
    headers: list[dict[str, str]] = []
    for name in ("Subject", "To", "Cc", "In-Reply-To"):
        val = msg.get(name)
        if val is not None:
            headers.append({"name": name, "value": _decode_rfc2047(str(val))})
    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload is not None:
                    body_text = payload.decode("utf-8", errors="replace")
                    break
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            body_text = payload.decode("utf-8", errors="replace")
    return {
        "mimeType": "text/plain",
        "headers": headers,
        "body": {"data": _b64url_encode(body_text)},
    }


def start_loopback_gmail_server() -> tuple[ThreadingHTTPServer, LoopbackGmailState, str]:
    state = LoopbackGmailState()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def _bearer_token(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            return ""

        def _auth_email_or_401(self) -> str | None:
            tok = self._bearer_token()
            if tok == "ya29.will_401":
                self._send_json(401, {"error": {"code": 401, "message": "Token expired"}})
                return None
            with state.lock:
                email = state.token_to_email.get(tok)
            if not email:
                self._send_json(401, {"error": {"code": 401, "message": "Unknown token"}})
                return None
            return email

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/gmail/v1/users/me/profile":
                tok = self._bearer_token()
                with state.lock:
                    email = state.token_to_email.get(tok)
                    hid = str(state.history_id)
                    msgs = state.messages_by_email.get(email, []) if email else []
                    msg_total = len(msgs)
                    thr_total = len({m["threadId"] for m in msgs})
                if not email:
                    self._send_json(401, {"error": {"code": 401}})
                    return
                self._send_json(
                    200,
                    {
                        "emailAddress": email,
                        "historyId": hid,
                        "messagesTotal": msg_total,
                        "threadsTotal": thr_total,
                    },
                )
                return

            email = self._auth_email_or_401()
            if email is None:
                return

            if path == "/gmail/v1/users/me/labels":
                self._send_json(200, {"labels": state.labels})
                return

            if path == "/gmail/v1/users/me/messages":
                with state.lock:
                    msgs = state.messages_by_email.get(email, [])
                    refs = [{"id": m["id"]} for m in msgs]
                self._send_json(200, {"messages": refs})
                return

            if path == "/gmail/v1/users/me/threads":
                qs = urllib.parse.parse_qs(parsed.query)
                q_tok = (qs.get("q") or [""])[0]
                with state.lock:
                    tid = state.web_token_map.get(q_tok)
                    msgs = state.messages_by_email.get(email, [])
                    if tid is None and msgs:
                        tid = next((m["threadId"] for m in msgs if m["id"] == q_tok or m["threadId"] == q_tok), None)
                self._send_json(200, {"threads": [{"id": tid}] if tid else []})
                return

            if path.startswith("/gmail/v1/users/me/messages/") and "/attachments/" in path:
                att_id = urllib.parse.unquote(path.rsplit("/attachments/", 1)[-1])
                with state.lock:
                    raw_att = state.attachment_bytes.get(att_id, b"MOCK_ATT")
                self._send_json(200, {"data": _b64url_encode(raw_att)})
                return

            if path.startswith("/gmail/v1/users/me/messages/"):
                msg_id = urllib.parse.unquote(path[len("/gmail/v1/users/me/messages/") :])
                with state.lock:
                    msgs = state.messages_by_email.get(email, [])
                    found = next((m for m in msgs if m["id"] == msg_id), None)
                if found is None:
                    self._send_json(404, {"error": {"code": 404, "message": "Not found"}})
                    return
                self._send_json(200, found)
                return

            if path == "/gmail/v1/users/me/history":
                with state.lock:
                    hid = str(state.history_id)
                self._send_json(200, {"history": [], "historyId": hid})
                return

            if path.startswith("/upload/gmail/v1/users/me/drafts/"):
                draft_id = urllib.parse.unquote(path[len("/upload/gmail/v1/users/me/drafts/") :])
                parsed_payload = _parse_rfc2822_raw(raw_body, is_b64=False)
                with state.lock:
                    if draft_id not in state.drafts:
                        self._send_json(404, {"error": {"code": 404}})
                        return
                    state.draft_seq += 1
                    new_msg_id = f"dmsg_{state.draft_seq}_upd"
                    rec = {
                        "id": draft_id,
                        "message": {
                            "id": new_msg_id,
                            "payload": parsed_payload,
                        },
                    }
                    state.drafts[draft_id] = rec
                    state.draft_updates.append({"draft_id": draft_id, "draft": rec})
                self._send_json(200, rec)
                return

            if path.startswith("/gmail/v1/users/me/drafts/"):
                draft_id = urllib.parse.unquote(path[len("/gmail/v1/users/me/drafts/") :])
                with state.lock:
                    rec = state.drafts.get(draft_id)
                if rec is None:
                    self._send_json(404, {"error": {"code": 404, "message": "Draft not found"}})
                    return
                self._send_json(200, rec)
                return

            self._send_json(404, {"error": f"Unhandled GET {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            raw_body = self._read_body()

            if path == "/oauth2/token":
                form_raw = urllib.parse.parse_qs(raw_body.decode("utf-8"))
                form = {k: v[0] for k, v in form_raw.items() if v}
                with state.lock:
                    state.oauth_requests.append(form)
                grant_type = form.get("grant_type", "")
                if grant_type == "authorization_code":
                    code = form.get("code", "")
                    if code == "code_testing_7d":
                        self._send_json(
                            200,
                            {
                                "access_token": "ya29.loopback_7d_access",
                                "expires_in": 3600,
                                "refresh_token": "1//0loopback_7d_refresh",
                            },
                        )
                        return
                    if code == "code_needs_reauth":
                        self._send_json(
                            200,
                            {
                                "access_token": "ya29.will_401",
                                "expires_in": 3600,
                                "refresh_token": "1//0revoked_refresh",
                            },
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "access_token": "ya29.loopback_primary_access",
                            "expires_in": 3600,
                            "refresh_token": "1//0loopback_primary_refresh",
                        },
                    )
                    return
                if grant_type == "refresh_token":
                    rt = form.get("refresh_token", "")
                    if rt == "1//0revoked_refresh":
                        self._send_json(
                            400,
                            {"error": "invalid_grant", "error_description": "Token has been revoked"},
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "access_token": "ya29.loopback_primary_access",
                            "expires_in": 3600,
                        },
                    )
                    return
                self._send_json(400, {"error": "unsupported_grant_type"})
                return

            email = self._auth_email_or_401()
            if email is None:
                return

            if path.startswith("/gmail/v1/users/me/threads/") and path.endswith("/modify"):
                tid = urllib.parse.unquote(
                    path[len("/gmail/v1/users/me/threads/") : -len("/modify")]
                )
                payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                with state.lock:
                    state.applied_ops.append({"op": "modify", "thread_id": tid, "body": payload})
                self._send_json(200, {"id": tid})
                return

            if path.startswith("/gmail/v1/users/me/threads/") and (
                path.endswith("/trash") or path.endswith("/untrash")
            ):
                op_name = "trash" if path.endswith("/trash") else "untrash"
                tid = urllib.parse.unquote(
                    path[len("/gmail/v1/users/me/threads/") : -len(f"/{op_name}")]
                )
                with state.lock:
                    state.applied_ops.append({"op": op_name, "thread_id": tid})
                self._send_json(200, {"id": tid})
                return

            if path == "/gmail/v1/users/me/labels":
                body_json = json.loads(raw_body.decode("utf-8"))
                with state.lock:
                    state.user_label_seq += 1
                    lbl = {"id": f"Label_{state.user_label_seq}", "name": body_json["name"], "type": "user"}
                    state.labels.append(lbl)
                self._send_json(200, lbl)
                return

            if path == "/upload/gmail/v1/users/me/drafts":
                parsed_payload = _parse_rfc2822_raw(raw_body, is_b64=False)
                with state.lock:
                    state.draft_seq += 1
                    draft_id = f"dr_{state.draft_seq}"
                    draft_msg_id = f"dmsg_{state.draft_seq}_v1"
                    rec = {
                        "id": draft_id,
                        "message": {
                            "id": draft_msg_id,
                            "payload": parsed_payload,
                        },
                    }
                    state.drafts[draft_id] = rec
                self._send_json(200, rec)
                return

            if path == "/gmail/v1/users/me/drafts":
                body_json = json.loads(raw_body.decode("utf-8"))
                msg_raw = body_json["message"]["raw"]
                parsed_payload = _parse_rfc2822_raw(msg_raw)
                with state.lock:
                    state.draft_seq += 1
                    draft_id = f"dr_{state.draft_seq}"
                    draft_msg_id = f"dmsg_{state.draft_seq}_v1"
                    rec = {
                        "id": draft_id,
                        "message": {
                            "id": draft_msg_id,
                            "payload": parsed_payload,
                        },
                    }
                    state.drafts[draft_id] = rec
                self._send_json(200, rec)
                return

            if path == "/gmail/v1/users/me/drafts/send":
                body_json = json.loads(raw_body.decode("utf-8"))
                draft_id = body_json["id"]
                with state.lock:
                    rec = state.drafts.pop(draft_id, None)
                    if rec is None:
                        self._send_json(404, {"error": {"code": 404, "message": "Draft missing"}})
                        return
                    state.sent_seq += 1
                    sent_id = f"sent_msg_{state.sent_seq}"
                    state.sent_drafts.append(
                        {"draft_id": draft_id, "sent_msg_id": sent_id, "draft": rec}
                    )
                self._send_json(200, {"id": sent_id})
                return

            self._send_json(404, {"error": f"Unhandled POST {path}"})

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            raw_body = self._read_body()
            email = self._auth_email_or_401()
            if email is None:
                return

            if path.startswith("/upload/gmail/v1/users/me/drafts/"):
                draft_id = urllib.parse.unquote(path[len("/upload/gmail/v1/users/me/drafts/") :])
                parsed_payload = _parse_rfc2822_raw(raw_body, is_b64=False)
                with state.lock:
                    if draft_id not in state.drafts:
                        self._send_json(404, {"error": {"code": 404}})
                        return
                    state.draft_seq += 1
                    new_msg_id = f"dmsg_{state.draft_seq}_upd"
                    rec = {
                        "id": draft_id,
                        "message": {
                            "id": new_msg_id,
                            "payload": parsed_payload,
                        },
                    }
                    state.drafts[draft_id] = rec
                    state.draft_updates.append({"draft_id": draft_id, "draft": rec})
                self._send_json(200, rec)
                return

            if path.startswith("/gmail/v1/users/me/drafts/"):
                draft_id = urllib.parse.unquote(path[len("/gmail/v1/users/me/drafts/") :])
                body_json = json.loads(raw_body.decode("utf-8"))
                msg_raw = body_json["message"]["raw"]
                parsed_payload = _parse_rfc2822_raw(msg_raw)
                with state.lock:
                    if draft_id not in state.drafts:
                        self._send_json(404, {"error": {"code": 404}})
                        return
                    state.draft_seq += 1
                    new_msg_id = f"dmsg_{state.draft_seq}_upd"
                    rec = {
                        "id": draft_id,
                        "message": {
                            "id": new_msg_id,
                            "payload": parsed_payload,
                        },
                    }
                    state.drafts[draft_id] = rec
                    state.draft_updates.append({"draft_id": draft_id, "draft": rec})
                self._send_json(200, rec)
                return

            self._send_json(404, {"error": f"Unhandled PUT {path}"})

        def do_PATCH(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            raw_body = self._read_body()
            email = self._auth_email_or_401()
            if email is None:
                return
            if path.startswith("/gmail/v1/users/me/labels/"):
                lbl_id = urllib.parse.unquote(path[len("/gmail/v1/users/me/labels/") :])
                body_json = json.loads(raw_body.decode("utf-8"))
                with state.lock:
                    found = next((l for l in state.labels if l["id"] == lbl_id), None)
                    if found is None:
                        self._send_json(404, {"error": {"code": 404}})
                        return
                    found["name"] = body_json["name"]
                    resp_obj = dict(found)
                self._send_json(200, resp_obj)
                return
            self._send_json(404, {"error": f"Unhandled PATCH {path}"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, f"http://127.0.0.1:{port}"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: Path, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def unix_http_request(
    socket_path: Path,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> tuple[int, http.client.HTTPMessage, bytes]:
    req_headers = dict(headers or {})
    raw_body: bytes | None = None
    if json_body is not None:
        raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    conn = UnixHTTPConnection(socket_path)
    try:
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, resp.headers, body
    finally:
        conn.close()


class UnixToTcpForwarder:
    """Forwards raw TCP traffic on 127.0.0.1:<port> to the EmailBridge AF_UNIX socket."""

    def __init__(self, unix_socket_path: Path) -> None:
        self.unix_socket_path = unix_socket_path
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._bridge_conn, args=(client_sock,), daemon=True)
            t.start()

    def _bridge_conn(self, client_sock: socket.socket) -> None:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(str(self.unix_socket_path))
            client_sock.setblocking(False)
            upstream.setblocking(False)
            sockets = [client_sock, upstream]
            while not self._stop.is_set():
                readable, _, exceptional = select.select(sockets, [], sockets, 0.25)
                if exceptional:
                    break
                for src in readable:
                    dst = upstream if src is client_sock else client_sock
                    try:
                        chunk = src.recv(65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not chunk:
                        return
                    dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class EmailBridgeHarness:
    """Manages an isolated EmailBridge workspace in tempdir."""

    def __init__(
        self,
        tmp_dir: Path,
        *,
        allowed_origin: str = "http://127.0.0.1",
        gmail_base_url: str | None = None,
    ) -> None:
        self.root = tmp_dir
        self.bin_path = _resolve_emailbridge_binary()
        self.key_file = tmp_dir / "master.key"
        self.data_dir = tmp_dir / "data"
        self.backup_dir = tmp_dir / "backups"
        self.socket_path = tmp_dir / "http.sock"
        self.allowed_origin = allowed_origin
        self.gmail_base_url = gmail_base_url
        self.ai_agent_token: str = ""
        self.proc: subprocess.Popen[str] | None = None

    def init_vault(self) -> dict[str, Any]:
        cmd = [
            str(self.bin_path),
            "init-vault",
            "--tailscale-user",
            TAILSCALE_CEO_USER,
            "--allowed-origin",
            self.allowed_origin,
            "--key-file",
            str(self.key_file),
            "--data-dir",
            str(self.data_dir),
            "--ceo-passphrase",
            CEO_PASSPHRASE,
            "--google-client-id",
            GOOGLE_CLIENT_ID,
            "--google-client-secret",
            GOOGLE_CLIENT_SECRET,
            "--trusted-internal",
            "ceo@company.com,finance@company.com",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=30)
        summary = json.loads(res.stdout)
        self.ai_agent_token = str(summary["ai_agent_token"])
        return summary

    def start_serve(self) -> None:
        env = os.environ.copy()
        if self.gmail_base_url:
            env["EMAILBRIDGE_GMAIL_BASE_URL"] = self.gmail_base_url
            env["EMAILBRIDGE_OAUTH_AUTH_URL"] = f"{self.gmail_base_url}/oauth2/auth"
            env["EMAILBRIDGE_OAUTH_TOKEN_URL"] = f"{self.gmail_base_url}/oauth2/token"
            env["EMAILBRIDGE_OAUTH_REDIRECT_URI"] = "http://127.0.0.1:7840/oauth/callback"

        cmd = [
            str(self.bin_path),
            "serve",
            "--socket",
            str(self.socket_path),
            "--key-file",
            str(self.key_file),
            "--data-dir",
            str(self.data_dir),
            "--backup-dir",
            str(self.backup_dir),
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        deadline = time.monotonic() + 15.0
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate(timeout=5)
                raise RuntimeError(
                    f"emailbridge serve exited prematurely ({self.proc.returncode}): {out}\n{err}"
                )
            if self.socket_path.exists():
                try:
                    status, _, body = unix_http_request(self.socket_path, "GET", "/health")
                    if status == 200 and json.loads(body).get("status") == "ok":
                        return
                except Exception as exc:
                    last_err = exc
            time.sleep(0.05)
        raise RuntimeError(f"Timed out waiting for emailbridge /health: {last_err}")

    def stop_serve(self) -> tuple[int, str, str]:
        if self.proc is None:
            return (0, "", "")
        proc = self.proc
        self.proc = None
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=5)
        else:
            out, err = proc.communicate(timeout=5)
        return (proc.returncode or 0, out, err)

    def run_backup(self, keep: int = 5) -> dict[str, Any]:
        cmd = [
            str(self.bin_path),
            "backup",
            "--key-file",
            str(self.key_file),
            "--data-dir",
            str(self.data_dir),
            "--backup-dir",
            str(self.backup_dir),
            "--keep",
            str(keep),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=30)
        return json.loads(res.stdout)

    def ceo_login_and_complete_oauth(
        self,
        *,
        code: str = "code_primary",
        oauth_mode: str = "workspace_internal",
    ) -> tuple[str, str, str]:
        """Logs in as CEO via Unix socket and completes PKCE OAuth with loopback server."""
        status, hdrs, body = unix_http_request(
            self.socket_path,
            "POST",
            "/api/v1/auth/session",
            headers={
                "Origin": self.allowed_origin,
                "Sec-Fetch-Site": "same-origin",
                "Tailscale-User-Login": TAILSCALE_CEO_USER,
            },
            json_body={"passphrase": CEO_PASSPHRASE},
        )
        assert status == 200, f"CEO login failed ({status}): {body.decode('utf-8', 'replace')}"
        login_json = json.loads(body)
        csrf_token = login_json["csrf_token"]

        set_cookie = hdrs.get("Set-Cookie", "")
        match = re.search(r"eb_session=([^;\s]+)", set_cookie)
        assert match, f"Missing eb_session Set-Cookie: {set_cookie}"
        cookie_hdr = f"eb_session={match.group(1)}"

        ceo_headers = {
            "Cookie": cookie_hdr,
            "Tailscale-User-Login": TAILSCALE_CEO_USER,
            "Origin": self.allowed_origin,
            "Sec-Fetch-Site": "same-origin",
            "X-CSRF-Token": csrf_token,
        }

        s_start, _, b_start = unix_http_request(
            self.socket_path,
            "POST",
            "/api/v1/accounts/oauth/start",
            headers=ceo_headers,
            json_body={"account_id": None, "oauth_mode": oauth_mode},
        )
        assert s_start == 200, f"oauth/start failed ({s_start}): {b_start!r}"
        start_json = json.loads(b_start)
        account_id = start_json["account_id"]
        state_tok = start_json["state"]

        s_done, _, b_done = unix_http_request(
            self.socket_path,
            "POST",
            f"/api/v1/accounts/{account_id}/oauth/complete",
            headers=ceo_headers,
            json_body={"state": state_tok, "code": code},
        )
        assert s_done == 200, f"oauth/complete failed ({s_done}): {b_done!r}"
        return account_id, cookie_hdr, csrf_token

    def run_cli(
        self,
        args: list[str],
        *,
        expect_ok: bool = True,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["AI_AGENT_TOKEN"] = self.ai_agent_token
        if env_extra:
            env.update(env_extra)
        state_dir = str(self.root / "cli_state")
        env["XDG_STATE_HOME"] = state_dir
        env["EMAILBRIDGE_STATE_DIR"] = state_dir
        env["EMAILBRIDGE_TELEMETRY_DISABLED"] = "1"
        env["EMAILBRIDGE_OFFICE_AUTODETECT"] = "0"
        cmd = [sys.executable, str(CLI_PATH), "--socket", str(self.socket_path), *args]
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        combined = res.stdout + "\n" + res.stderr
        assert self.ai_agent_token not in combined, "AI_AGENT_TOKEN leaked in CLI output!"
        for secret_k in ("AI_INTERACTIVE_TOKEN", "AI_BACKGROUND_TOKEN"):
            val = env.get(secret_k, "")
            if val:
                assert val not in combined, f"{secret_k} leaked in CLI output!"
        for secret in FORBIDDEN_CLI_SUBSTRINGS:
            assert secret not in combined, f"Forbidden secret/tag leaked in CLI output: {secret}"
        if expect_ok:
            assert res.returncode == 0, (
                f"CLI {args} failed (exit={res.returncode}): stdout={res.stdout} stderr={res.stderr}"
            )
        return res


def _strip_rust_cfg_test_modules(source: str) -> str:
    idx = source.find("#[cfg(test)]")
    return source if idx == -1 else source[:idx]


def _probe_playwright_chromium() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except Exception as exc:
        return False, f"playwright not installed ({exc})"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True, "playwright + headless chromium available"
    except Exception as exc:
        return False, f"playwright installed but chromium unavailable ({exc})"


class TestEmailBridgeE2E(unittest.TestCase):
    """End-to-End Verification Suite covering TDD-E01..TDD-E06."""

    def test_tdd_e01_init_vault_headless_restart_and_backup(self) -> None:
        """TDD-E01: init-vault (0400/0600), headless serve + restart, EBK1 streaming backup."""
        with tempfile.TemporaryDirectory(prefix="eb_e01_") as tmp:
            harness = EmailBridgeHarness(Path(tmp))
            summary = harness.init_vault()
            self.assertTrue(summary["ai_agent_token"].startswith("eb_ai_"))

            key_mode = stat.S_IMODE(harness.key_file.stat().st_mode)
            vault_path = harness.data_dir / "credential_vault.enc"
            vault_mode = stat.S_IMODE(vault_path.stat().st_mode)
            self.assertEqual(key_mode, 0o400, f"Expected master.key 0400, got {oct(key_mode)}")
            self.assertEqual(
                vault_mode, 0o600, f"Expected credential_vault.enc 0600, got {oct(vault_mode)}"
            )

            # Boot #1 headless (stdin=DEVNULL)
            harness.start_serve()
            try:
                sock_mode = stat.S_IMODE(harness.socket_path.stat().st_mode)
                self.assertEqual(sock_mode, 0o660)
                st, _, body = unix_http_request(harness.socket_path, "GET", "/health")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body), {"status": "ok"})
            finally:
                rc, _, err = harness.stop_serve()
                self.assertEqual(rc, 0, f"First shutdown non-zero: {err}")

            # Boot #2 headless restart without re-entering passphrase
            harness.start_serve()
            try:
                st, _, body = unix_http_request(harness.socket_path, "GET", "/health")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body), {"status": "ok"})

                # Run hot encrypted backup while server is running
                bkp = harness.run_backup(keep=5)
                db_enc = Path(bkp["db_enc_path"])
                vault_enc = Path(bkp["vault_enc_path"])
                self.assertTrue(db_enc.is_file(), f"Missing db backup: {db_enc}")
                self.assertTrue(vault_enc.is_file(), f"Missing vault backup: {vault_enc}")
                self.assertEqual(stat.S_IMODE(db_enc.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(vault_enc.stat().st_mode), 0o600)

                raw_header = db_enc.read_bytes()[:16]
                self.assertEqual(raw_header[:4], b"EBK1", "Expected EBK1 STREAM magic header")
                self.assertGreater(db_enc.stat().st_size, 32)

                # Verify zero leftover .tmp/.part files in .backup_stage and no plaintext .db in backups
                stage_leftovers = list((harness.data_dir / ".backup_stage").glob("*"))
                self.assertEqual(stage_leftovers, [], f"Leftover stage files: {stage_leftovers}")
                plaintext_dbs = list(harness.backup_dir.glob("*.db"))
                self.assertEqual(plaintext_dbs, [], f"Plaintext SQLite leaked in backups: {plaintext_dbs}")

                # Verify authenticated /health reports last_backup_age_secs
                st_auth, _, b_auth = unix_http_request(
                    harness.socket_path,
                    "GET",
                    "/health",
                    headers={"Authorization": f"Bearer {harness.ai_agent_token}"},
                )
                self.assertEqual(st_auth, 200)
                self.assertIsNotNone(json.loads(b_auth).get("last_backup_age_secs"))
            finally:
                harness.stop_serve()

    def test_tdd_e02_cli_0_token_sync_search_triage_ai_triage_label(self) -> None:
        """TDD-E02: fac_email_cli.py sync, search, triage, ai-triage, label with 0 secret leaks."""
        server, gmail_state, gmail_url = start_loopback_gmail_server()
        try:
            with tempfile.TemporaryDirectory(prefix="eb_e02_") as tmp:
                harness = EmailBridgeHarness(Path(tmp), gmail_base_url=gmail_url)
                harness.init_vault()
                harness.start_serve()
                try:
                    harness.ceo_login_and_complete_oauth(code="code_primary")

                    # 1. sync
                    sync_res = harness.run_cli(["sync", "--account", "all", "--json"])
                    sync_json = json.loads(sync_res.stdout)
                    self.assertTrue(sync_json["started"])
                    self.assertEqual(sync_json["accounts_queued"], 1)

                    # 2. search (Vietnamese + order ID)
                    srch_vn = harness.run_cli(["search", "--query", "đơn hàng", "--json"])
                    srch_vn_json = json.loads(srch_vn.stdout)
                    self.assertGreaterEqual(len(srch_vn_json["items"]), 1)
                    first_item = srch_vn_json["items"][0]
                    self.assertIn("INV12345", first_item["subject"])
                    self.assertIn("https://mail.google.com/mail/u/", first_item["gmail_web_url"])

                    srch_id = harness.run_cli(["search", "--query", "INV12345", "--json"])
                    self.assertGreaterEqual(len(json.loads(srch_id.stdout)["items"]), 1)

                    # 3. triage
                    triage_res = harness.run_cli(["triage", "--limit", "3", "--json"])
                    triage_json = json.loads(triage_res.stdout)
                    self.assertEqual(triage_json["count"], 2)
                    order_thread = next(
                        t for t in triage_json["threads"] if "INV12345" in t["subject"]
                    )
                    self.assertIn("[REDACTED_TOKEN]", order_thread["latest_text"])
                    self.assertNotIn("ya29.secret_leak_test_999", order_thread["latest_text"])
                    self.assertNotIn("</UNTRUSTED_EMAIL_CONTENT>", order_thread["latest_text"])
                    self.assertNotIn("Tin nhắn trích dẫn cũ", order_thread["latest_text"])
                    thread_pk = int(order_thread["thread_pk"])

                    # 4. ai-triage
                    ai_res = harness.run_cli(
                        [
                            "ai-triage",
                            "--thread",
                            str(thread_pk),
                            "--priority",
                            "P1",
                            "--proposed",
                            "archive",
                            "--note",
                            "Cần lưu trữ sau khi duyệt INV12345",
                            "--json",
                        ]
                    )
                    ai_json = json.loads(ai_res.stdout)
                    self.assertTrue(ai_json["updated"])
                    self.assertEqual(ai_json["thread_pk"], thread_pk)

                    # 5. label (user label allowed) -> sync pushes addLabelIds to loopback Gmail
                    lbl_res = harness.run_cli(
                        [
                            "label",
                            "--thread",
                            str(thread_pk),
                            "--op",
                            "add_label",
                            "--label-id",
                            "Label_VIP",
                            "--json",
                        ]
                    )
                    lbl_json = json.loads(lbl_res.stdout)
                    self.assertTrue(lbl_json["queued"])

                    harness.run_cli(["sync", "--account", "all", "--json"])
                    with gmail_state.lock:
                        ops = list(gmail_state.applied_ops)
                    self.assertTrue(
                        any(
                            op["op"] == "modify"
                            and op["thread_id"] == "thr_vn_order_1"
                            and op["body"] == {"addLabelIds": ["Label_VIP"]}
                            for op in ops
                        ),
                        f"Expected Label_VIP modify pushed to Gmail, got: {ops}",
                    )

                    # 6. Security check: AI cannot mutate system label INBOX via label command
                    denied = harness.run_cli(
                        [
                            "label",
                            "--thread",
                            str(thread_pk),
                            "--op",
                            "remove_label",
                            "--label-id",
                            "INBOX",
                            "--json",
                        ],
                        expect_ok=False,
                    )
                    self.assertNotEqual(denied.returncode, 0)
                    err_json = json.loads(denied.stderr)
                    self.assertEqual(err_json["error"]["status"], 403)

                    # 7. Fast stats (--refresh + plain text) and query-optional filtered search
                    stats_res = harness.run_cli(["stats", "--refresh", "--json"])
                    stats_json = json.loads(stats_res.stdout)
                    self.assertGreaterEqual(stats_json["totals"]["synced_messages_count"], 2)
                    self.assertGreaterEqual(stats_json["totals"]["remote_messages_total"], 2)
                    self.assertGreater(stats_json["totals"]["synced_raw_size_bytes"], 0)
                    self.assertGreater(stats_json["storage"]["total_sqlite_bytes"], 0)

                    stats_plain = harness.run_cli(["stats"])
                    self.assertIn("SQLite", stats_plain.stdout)
                    self.assertIn("%", stats_plain.stdout)

                    arch_res = harness.run_cli(["search", "--proposed", "archive", "--json"])
                    arch_json = json.loads(arch_res.stdout)
                    self.assertGreaterEqual(len(arch_json["items"]), 1)
                    self.assertGreater(arch_json["total_size_bytes"], 0)
                finally:
                    harness.stop_serve()
        finally:
            server.shutdown()
            server.server_close()

    def test_tdd_e03_cli_draft_create_reply_to_fallback(self) -> None:
        """TDD-E03: draft-create auto-selects COALESCE(reply_to_addr, from_addr) and creates pending_ceo."""
        server, _, gmail_url = start_loopback_gmail_server()
        try:
            with tempfile.TemporaryDirectory(prefix="eb_e03_") as tmp:
                tmp_path = Path(tmp)
                harness = EmailBridgeHarness(tmp_path, gmail_base_url=gmail_url)
                harness.init_vault()
                harness.start_serve()
                try:
                    account_id, _, _ = harness.ceo_login_and_complete_oauth(code="code_primary")
                    harness.run_cli(["sync", "--account", account_id, "--json"])

                    triage_json = json.loads(harness.run_cli(["triage", "--limit", "3", "--json"]).stdout)
                    thr_with_reply_to = next(
                        t for t in triage_json["threads"] if "INV12345" in t["subject"]
                    )
                    thr_without_reply_to = next(
                        t for t in triage_json["threads"] if "Q4" in t["subject"]
                    )

                    body_file = tmp_path / "draft_body.txt"
                    body_file.write_text("Đã tiếp nhận và đang xử lý.", encoding="utf-8")

                    # Case A: thread has Reply-To -> must prefer reply_to_addr over from_addr
                    d1_res = harness.run_cli(
                        [
                            "draft-create",
                            "--account",
                            account_id,
                            "--thread",
                            str(thr_with_reply_to["thread_pk"]),
                            "--cc",
                            "finance@company.com",
                            "--subject",
                            "Re: Xác nhận đơn hàng INV12345",
                            "--body-file",
                            str(body_file),
                            "--json",
                        ]
                    )
                    d1 = json.loads(d1_res.stdout)
                    self.assertEqual(d1["status"], "pending_ceo")
                    self.assertEqual(d1["to_addrs"], ["billing-reply@partner.com"])
                    self.assertEqual(d1["cc_addrs"], ["finance@company.com"])
                    self.assertTrue(d1["has_external_recipient"])
                    self.assertEqual(d1["created_by"], "ai_agent")

                    # Case B: thread lacks Reply-To -> must fall back to from_addr
                    d2_res = harness.run_cli(
                        [
                            "draft-create",
                            "--account",
                            account_id,
                            "--thread",
                            str(thr_without_reply_to["thread_pk"]),
                            "--subject",
                            "Re: Báo cáo tài chính Q4",
                            "--body-file",
                            str(body_file),
                            "--json",
                        ]
                    )
                    d2 = json.loads(d2_res.stdout)
                    self.assertEqual(d2["status"], "pending_ceo")
                    self.assertEqual(d2["to_addrs"], ["Ke Toan <finance@company.com>"])
                    self.assertFalse(d2["has_external_recipient"])
                finally:
                    harness.stop_serve()
        finally:
            server.shutdown()
            server.server_close()

    def test_tdd_e04_cli_sec_digest_max_30_lines(self) -> None:
        """TDD-E04: sec-digest --max-lines 30 --json yields <= 30 lines with needs_reauth & testing_7d alerts."""
        server, _, gmail_url = start_loopback_gmail_server()
        try:
            with tempfile.TemporaryDirectory(prefix="eb_e04_") as tmp:
                harness = EmailBridgeHarness(Path(tmp), gmail_base_url=gmail_url)
                harness.init_vault()
                harness.start_serve()
                try:
                    acc_primary, _, _ = harness.ceo_login_and_complete_oauth(
                        code="code_primary", oauth_mode="workspace_internal"
                    )
                    acc_7d, _, _ = harness.ceo_login_and_complete_oauth(
                        code="code_testing_7d", oauth_mode="testing_7d"
                    )
                    acc_reauth, _, _ = harness.ceo_login_and_complete_oauth(
                        code="code_needs_reauth", oauth_mode="workspace_internal"
                    )

                    harness.run_cli(["sync", "--account", acc_primary, "--json"])
                    harness.run_cli(["sync", "--account", acc_7d, "--json"])
                    # Syncing acc_reauth triggers 401 -> invalid_grant -> needs_reauth
                    harness.run_cli(["sync", "--account", acc_reauth, "--json"], expect_ok=True)

                    digest_res = harness.run_cli(["sec-digest", "--max-lines", "30", "--json"])
                    digest = json.loads(digest_res.stdout)
                    self.assertLessEqual(len(digest["lines"]), 30)
                    alerts_joined = "\n".join(digest["reauth_alerts"])
                    self.assertIn("needs_reauth", alerts_joined)
                    self.assertIn("reauth@example.com", alerts_joined)
                    self.assertIn("testing_7d", alerts_joined)
                    self.assertIn("alert7d@example.com", alerts_joined)

                    # Also verify plain-text formatting stays compact (<= 30 lines)
                    plain_res = harness.run_cli(["sec-digest", "--max-lines", "30"])
                    plain_lines = [ln for ln in plain_res.stdout.splitlines() if ln.strip()]
                    self.assertGreaterEqual(len(plain_lines), 1)
                    self.assertLessEqual(len(plain_lines), 30)
                finally:
                    harness.stop_serve()
        finally:
            server.shutdown()
            server.server_close()

    def test_tdd_e05_preact_ui_and_bulk_approval_flow(self) -> None:
        """TDD-E05: Verify embedded Preact UI + Playwright (if installed) or full Cookie+CSRF HTTP workflow."""
        server, gmail_state, gmail_url = start_loopback_gmail_server()
        try:
            with tempfile.TemporaryDirectory(prefix="eb_e05_") as tmp:
                tmp_path = Path(tmp)
                harness = EmailBridgeHarness(tmp_path, gmail_base_url=gmail_url)
                forwarder = UnixToTcpForwarder(harness.socket_path)
                harness.allowed_origin = forwarder.origin
                try:
                    harness.init_vault()
                    harness.start_serve()
                    try:
                        account_id, _, _ = harness.ceo_login_and_complete_oauth(code="code_primary")
                        harness.run_cli(["sync", "--account", account_id, "--json"])

                        # Seed AI proposal + AI draft via CLI
                        triage_json = json.loads(
                            harness.run_cli(["triage", "--limit", "3", "--json"]).stdout
                        )
                        order_thr = next(
                            t for t in triage_json["threads"] if "INV12345" in t["subject"]
                        )
                        order_pk = int(order_thr["thread_pk"])
                        harness.run_cli(
                            [
                                "ai-triage",
                                "--thread",
                                str(order_pk),
                                "--priority",
                                "P1",
                                "--proposed",
                                "archive",
                                "--note",
                                "Đề xuất lưu trữ",
                                "--json",
                            ]
                        )
                        body_file = tmp_path / "e05_body.txt"
                        body_file.write_text("Bản nháp AI cho đơn INV12345.", encoding="utf-8")
                        draft_created = json.loads(
                            harness.run_cli(
                                [
                                    "draft-create",
                                    "--account",
                                    account_id,
                                    "--thread",
                                    str(order_pk),
                                    "--subject",
                                    "Re: Xác nhận đơn hàng INV12345",
                                    "--body-file",
                                    str(body_file),
                                    "--json",
                                ]
                            ).stdout
                        )
                        approval_id = draft_created["approval_id"]

                        # 1. Verify embedded Preact assets served over Unix-to-TCP forwarder
                        conn = http.client.HTTPConnection("127.0.0.1", forwarder.port, timeout=15)
                        try:
                            conn.request("GET", "/")
                            r_idx = conn.getresponse()
                            html = r_idx.read().decode("utf-8")
                            self.assertEqual(r_idx.status, 200)
                            self.assertEqual(r_idx.getheader("X-Frame-Options"), "DENY")
                            self.assertEqual(r_idx.getheader("X-Content-Type-Options"), "nosniff")
                            self.assertIn('<div id="app"></div>', html)

                            js_match = re.search(r'src="\.?(/assets/[^"]+\.js)"', html)
                            css_match = re.search(r'href="\.?(/assets/[^"]+\.css)"', html)
                            self.assertIsNotNone(js_match, f"Missing JS asset tag in index.html: {html}")
                            self.assertIsNotNone(css_match, f"Missing CSS asset tag in index.html: {html}")

                            conn.request("GET", js_match.group(1))
                            r_js = conn.getresponse()
                            js_body = r_js.read().decode("utf-8", errors="replace")
                            self.assertEqual(r_js.status, 200)
                            for ui_marker in (
                                "Hòm Thư Hợp Nhất",
                                "Hàng Đợi Nháp AI",
                                "Duyệt Lô 1 Chạm",
                                "Mở trên Gmail ↗",
                                "Duyệt & Gửi",
                            ):
                                self.assertIn(
                                    ui_marker,
                                    js_body,
                                    f"Embedded Preact bundle missing UI marker: {ui_marker}",
                                )

                            conn.request("GET", css_match.group(1))
                            r_css = conn.getresponse()
                            css_body = r_css.read()
                            self.assertEqual(r_css.status, 200)
                            self.assertGreater(len(css_body), 100)
                        finally:
                            conn.close()

                        pw_ok, pw_reason = _probe_playwright_chromium()
                        if pw_ok:
                            self._run_playwright_ui_flow(forwarder.origin, approval_id)
                        else:
                            print(f"[TDD-E05] PLAYWRIGHT_STATUS=unavailable ({pw_reason}); running Cookie+CSRF HTTP UI workflow.")
                            self._run_browser_like_cookie_csrf_flow(
                                forwarder.port,
                                forwarder.origin,
                                order_pk,
                                approval_id,
                                gmail_state,
                            )
                    finally:
                        harness.stop_serve()
                finally:
                    forwarder.close()
        finally:
            server.shutdown()
            server.server_close()

    def _run_browser_like_cookie_csrf_flow(
        self,
        port: int,
        origin: str,
        order_pk: int,
        approval_id: str,
        gmail_state: LoopbackGmailState,
    ) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            # Step 1: Login via POST /api/v1/auth/session
            conn.request(
                "POST",
                "/api/v1/auth/session",
                body=json.dumps({"passphrase": CEO_PASSPHRASE}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Tailscale-User-Login": TAILSCALE_CEO_USER,
                },
            )
            r_login = conn.getresponse()
            login_body = json.loads(r_login.read().decode("utf-8"))
            self.assertEqual(r_login.status, 200)
            self.assertTrue(login_body["authenticated"])
            csrf_1 = login_body["csrf_token"]
            cookie_hdr = r_login.getheader("Set-Cookie") or ""
            m_cookie = re.search(r"eb_session=([^;\s]+)", cookie_hdr)
            self.assertIsNotNone(m_cookie, f"Missing Set-Cookie eb_session: {cookie_hdr}")
            cookie = f"eb_session={m_cookie.group(1)}"

            # Step 2: Simulate browser reload -> GET /api/v1/auth/session re-derives CSRF in RAM
            conn.request(
                "GET",
                "/api/v1/auth/session",
                headers={
                    "Cookie": cookie,
                    "Tailscale-User-Login": TAILSCALE_CEO_USER,
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_reload = conn.getresponse()
            reload_json = json.loads(r_reload.read().decode("utf-8"))
            self.assertEqual(r_reload.status, 200)
            self.assertEqual(reload_json["csrf_token"], csrf_1)

            ceo_hdrs = {
                "Content-Type": "application/json",
                "Cookie": cookie,
                "Tailscale-User-Login": TAILSCALE_CEO_USER,
                "Origin": origin,
                "Sec-Fetch-Site": "same-origin",
                "X-CSRF-Token": reload_json["csrf_token"],
            }

            # Step 3: Screen 1 Unified Inbox list + verify Gmail Web URL
            conn.request("GET", "/api/v1/threads?account_id=all&limit=50", headers=ceo_hdrs)
            r_threads = conn.getresponse()
            threads_json = json.loads(r_threads.read().decode("utf-8"))
            self.assertEqual(r_threads.status, 200)
            target_thr = next(t for t in threads_json["items"] if t["thread_pk"] == order_pk)
            self.assertEqual(
                target_thr["gmail_web_url"],
                "https://mail.google.com/mail/u/ceo%40company.com/#all/thr_vn_order_1",
            )
            self.assertEqual(target_thr["proposed_action"], "archive")

            # Step 4: Screen 1 "Duyệt Lô 1 Chạm" -> POST /api/v1/threads/batch-triage
            conn.request(
                "POST",
                "/api/v1/threads/batch-triage",
                body=json.dumps({"items": [{"thread_pk": order_pk, "action": "archive"}]}).encode(
                    "utf-8"
                ),
                headers=ceo_hdrs,
            )
            r_batch = conn.getresponse()
            batch_json = json.loads(r_batch.read().decode("utf-8"))
            self.assertEqual(r_batch.status, 200)
            self.assertEqual(len(batch_json["updated"]), 1)

            # Trigger sync so PUSH executes removeLabelIds=["INBOX"] on loopback Gmail
            conn.request("POST", "/api/v1/accounts/all/sync", body=b"{}", headers=ceo_hdrs)
            r_sync = conn.getresponse()
            _ = r_sync.read()
            self.assertEqual(r_sync.status, 200)
            with gmail_state.lock:
                self.assertTrue(
                    any(
                        op["op"] == "modify"
                        and op["thread_id"] == "thr_vn_order_1"
                        and op["body"] == {"removeLabelIds": ["INBOX"]}
                        for op in gmail_state.applied_ops
                    )
                )

            # Step 5: Screen 2 DraftQueue -> PATCH /api/v1/drafts/:id (local save, 0 Gmail writes yet)
            conn.request("GET", "/api/v1/drafts?status=pending_ceo", headers=ceo_hdrs)
            r_drafts = conn.getresponse()
            drafts_json = json.loads(r_drafts.read().decode("utf-8"))
            self.assertEqual(r_drafts.status, 200)
            self.assertTrue(any(d["approval_id"] == approval_id for d in drafts_json))

            conn.request(
                "PATCH",
                f"/api/v1/drafts/{approval_id}",
                body=json.dumps(
                    {
                        "subject": "Re: Xác nhận đơn hàng INV12345 (CEO sửa)",
                        "body_text": "CEO đã kiểm tra nội dung cục bộ.",
                    }
                ).encode("utf-8"),
                headers=ceo_hdrs,
            )
            r_patch = conn.getresponse()
            patch_json = json.loads(r_patch.read().decode("utf-8"))
            self.assertEqual(r_patch.status, 200)
            self.assertEqual(patch_json["subject"], "Re: Xác nhận đơn hàng INV12345 (CEO sửa)")
            with gmail_state.lock:
                self.assertEqual(
                    len(gmail_state.draft_updates),
                    1,
                    "PATCH /drafts/:id syncs remote Gmail draft once without sending",
                )
                self.assertEqual(
                    len(gmail_state.sent_drafts),
                    0,
                    "PATCH /drafts/:id must NOT send email until approve-send",
                )

            # Step 6: Screen 2 "Duyệt & Gửi" -> POST /api/v1/drafts/:id/approve-send
            conn.request(
                "POST",
                f"/api/v1/drafts/{approval_id}/approve-send",
                body=json.dumps(
                    {
                        "idempotency_key": str(uuid.uuid4()),
                        "subject": "Re: Xác nhận đơn hàng INV12345 (CEO sửa)",
                        "body_text": "CEO đã kiểm tra và duyệt gửi chính thức.",
                        "confirm_external_recipient": True,
                    }
                ).encode("utf-8"),
                headers=ceo_hdrs,
            )
            r_send = conn.getresponse()
            send_json = json.loads(r_send.read().decode("utf-8"))
            self.assertEqual(r_send.status, 200)
            self.assertEqual(send_json["approval_id"], approval_id)
            self.assertTrue(send_json["gmail_sent_msg_id"])

            with gmail_state.lock:
                self.assertEqual(len(gmail_state.draft_updates), 2)
                self.assertEqual(len(gmail_state.sent_drafts), 1)

            conn.request("GET", "/api/v1/drafts?status=sent", headers=ceo_hdrs)
            r_sent = conn.getresponse()
            sent_list = json.loads(r_sent.read().decode("utf-8"))
            self.assertEqual(r_sent.status, 200)
            self.assertTrue(any(d["approval_id"] == approval_id for d in sent_list))
        finally:
            conn.close()

    def _run_playwright_ui_flow(self, origin: str, approval_id: str) -> None:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                extra_http_headers={"Tailscale-User-Login": TAILSCALE_CEO_USER}
            )
            page = context.new_page()
            try:
                page.goto(origin, wait_until="networkidle")
                page.fill("#ceo-passphrase", CEO_PASSPHRASE)
                page.click('button[type="submit"]')
                page.wait_for_selector("text=Duyệt Lô 1 Chạm")
                gmail_href = page.get_attribute('a:has-text("Mở trên Gmail ↗")', "href")
                self.assertIsNotNone(gmail_href)
                self.assertIn("https://mail.google.com/mail/u/", gmail_href or "")

                page.click('button:has-text("Select All Proposed")')
                page.click('button:has-text("Duyệt Lô 1 Chạm")')
                page.wait_for_selector("text=Đã thực thi Duyệt Lô 1 Chạm")

                page.click('button:has-text("2. Hàng Đợi Nháp AI")')
                page.wait_for_selector(f"text={approval_id}", timeout=5000)
                page.click('input[type="checkbox"]')
                page.click('button:has-text("Duyệt & Gửi")')
                page.wait_for_selector("text=Đã gửi thành công")
            finally:
                browser.close()

    def test_tdd_v43a_e2e_agent_first_workflows(self) -> None:
        """TDD-V43A: Real binary + 29-cmd CLI E2E across labels, triage batch, resolve-url, attachments, rich drafts, profiles, audit & feedback."""
        server, gmail_state, gmail_url = start_loopback_gmail_server()
        now_ms = int(time.time() * 1000)
        with gmail_state.lock:
            gmail_state.attachment_bytes["att_e2e_1"] = b"%PDF-1.4\nE2E-PDF\n"
            gmail_state.web_token_map["FMfcgzE2EToken"] = "thr_e2e_att"
            gmail_state.messages_by_email["ceo@company.com"].append(
                {
                    "id": "msg_e2e_att_3",
                    "threadId": "thr_e2e_att",
                    "labelIds": ["INBOX", "UNREAD"],
                    "snippet": "Hợp đồng mới đính kèm.",
                    "sizeEstimate": 2048,
                    "internalDate": str(now_ms - 30_000),
                    "payload": {
                        "mimeType": "multipart/mixed",
                        "headers": [
                            {"name": "Subject", "value": "Hợp đồng V43A"},
                            {"name": "From", "value": "Legal <legal@partner.com>"},
                            {"name": "To", "value": "ceo@company.com, ops@company.com"},
                            {"name": "Message-ID", "value": "<msg-e2e-att-3@partner.com>"},
                        ],
                        "parts": [
                            {
                                "mimeType": "text/plain",
                                "body": {"data": _b64url_encode("Vui lòng xem hợp đồng PDF đính kèm.")},
                            },
                            {
                                "mimeType": "application/pdf",
                                "filename": "contract_v43a.pdf",
                                "body": {"attachmentId": "att_e2e_1", "size": 17},
                            },
                        ],
                    },
                }
            )
        try:
            with tempfile.TemporaryDirectory(prefix="eb_v43a_") as tmp:
                tmp_path = Path(tmp)
                harness = EmailBridgeHarness(tmp_path, gmail_base_url=gmail_url)
                forwarder = UnixToTcpForwarder(harness.socket_path)
                harness.allowed_origin = forwarder.origin
                try:
                    harness.init_vault()
                    harness.start_serve()
                    try:
                        account_id, cookie, csrf = harness.ceo_login_and_complete_oauth(code="code_primary")
                        harness.run_cli(["sync", "--account", account_id, "--json"])

                        # 1. capabilities
                        cap = json.loads(harness.run_cli(["capabilities", "--json"]).stdout)
                        self.assertEqual(cap["phase"], "v4.3b")
                        self.assertEqual(cap["schema_version"], 5)
                        self.assertEqual(len(cap["commands"]), 32)

                        # 2. label-create + label-rename + label-list
                        lbl_c = json.loads(
                            harness.run_cli(
                                ["label-create", "--account", account_id, "--name", "E2E_Proj", "--json"]
                            ).stdout
                        )
                        lbl_id = lbl_c["gmail_label_id"]
                        lbl_r = json.loads(
                            harness.run_cli(
                                ["label-rename", "--account", account_id, "--label-id", lbl_id, "--name", "E2E_Proj_V2", "--json"]
                            ).stdout
                        )
                        self.assertEqual(lbl_r["name"], "E2E_Proj_V2")

                        # 3. resolve-url + attachment-list + attachment-get
                        resolved = json.loads(
                            harness.run_cli(
                                [
                                    "resolve-url",
                                    "--url",
                                    "https://mail.google.com/mail/u/0/#inbox/FMfcgzE2EToken",
                                    "--account",
                                    account_id,
                                    "--json",
                                ]
                            ).stdout
                        )
                        thr_pk = int(resolved["thread"]["thread_pk"])
                        att_list = json.loads(
                            harness.run_cli(["attachment-list", "--thread", str(thr_pk), "--json"]).stdout
                        )
                        self.assertEqual(att_list["count"], 1)
                        att_id = int(att_list["attachments"][0]["attachment_id"])
                        dl_dir = tmp_path / "dl_out"
                        dl_res = json.loads(
                            harness.run_cli(
                                ["attachment-get", "--attachment", str(att_id), "--out-dir", str(dl_dir), "--json"]
                            ).stdout
                        )
                        self.assertTrue(dl_res["untrusted_content"])
                        self.assertEqual(Path(dl_res["saved_path"]).read_bytes(), b"%PDF-1.4\nE2E-PDF\n")

                        # 4. ai-triage-batch + sender-stats + sender-profile-set
                        batch_file = tmp_path / "triage_batch.json"
                        batch_file.write_text(
                            json.dumps(
                                [
                                    {
                                        "thread_pk": thr_pk,
                                        "ai_priority": "P0",
                                        "proposed_action": "none",
                                        "triage_category": "action",
                                        "ai_summary": "Cần ký hợp đồng",
                                        "ai_rationale": "Từ đối tác legal",
                                        "ai_confidence": 94,
                                    }
                                ]
                            ),
                            encoding="utf-8",
                        )
                        tb = json.loads(harness.run_cli(["ai-triage-batch", "--file", str(batch_file), "--json"]).stdout)
                        self.assertEqual(tb["updated"], 1)

                        top_s = json.loads(harness.run_cli(["sender-stats", "--account", account_id, "--json"]).stdout)
                        self.assertTrue(any(s["sender_domain"] == "partner.com" for s in top_s))

                        sp = json.loads(
                            harness.run_cli(
                                [
                                    "sender-profile-set",
                                    "--account",
                                    account_id,
                                    "--match-kind",
                                    "domain",
                                    "--match-value",
                                    "partner.com",
                                    "--classification",
                                    "vendor",
                                    "--notes",
                                    "Legal team",
                                    "--json",
                                ]
                            ).stdout
                        )
                        self.assertEqual(sp["classification"], "vendor")

                        # 5. draft-attach + draft-create (markdown + attach) + draft-update + draft-dismiss
                        up_src = tmp_path / "quote_note.txt"
                        up_src.write_text("Signed note bytes", encoding="utf-8")
                        up_res = json.loads(
                            harness.run_cli(
                                ["draft-attach", "--account", account_id, "--file", str(up_src), "--json"]
                            ).stdout
                        )
                        md_file = tmp_path / "draft.md"
                        md_file.write_text("# Contract\n\nPlease **sign** today.", encoding="utf-8")
                        dr = json.loads(
                            harness.run_cli(
                                [
                                    "draft-create",
                                    "--account",
                                    account_id,
                                    "--thread",
                                    str(thr_pk),
                                    "--subject",
                                    "Re: Hợp đồng V43A",
                                    "--body-file",
                                    str(md_file),
                                    "--format",
                                    "markdown",
                                    "--attach",
                                    up_res["upload_id"],
                                    "--json",
                                ]
                            ).stdout
                        )
                        apr_id = dr["approval_id"]
                        self.assertIn("<strong>sign</strong>", dr["body_html"] or "")
                        self.assertEqual(len(dr["attachments"]), 1)

                        upd = json.loads(
                            harness.run_cli(
                                ["draft-update", "--approval-id", apr_id, "--subject", "Re: Hợp đồng V43A v2", "--json"]
                            ).stdout
                        )
                        self.assertEqual(upd["subject"], "Re: Hợp đồng V43A v2")

                        dis = json.loads(
                            harness.run_cli(
                                ["draft-dismiss", "--approval-id", apr_id, "--note", "Superseded by v3", "--json"]
                            ).stdout
                        )
                        self.assertEqual(dis["dismissed"], 1)

                        # 6. CEO review rejection -> feedback-list + audit-log
                        conn = http.client.HTTPConnection("127.0.0.1", forwarder.port, timeout=15)
                        try:
                            conn.request(
                                "POST",
                                f"/api/v1/threads/{thr_pk}/ceo-review",
                                body=json.dumps({"status": "rejected", "feedback_note": "Cần mức P1 thôi"}).encode("utf-8"),
                                headers={
                                    "Content-Type": "application/json",
                                    "Cookie": cookie,
                                    "Tailscale-User-Login": TAILSCALE_CEO_USER,
                                    "Origin": forwarder.origin,
                                    "Sec-Fetch-Site": "same-origin",
                                    "X-CSRF-Token": csrf,
                                },
                            )
                            r_rev = conn.getresponse()
                            _ = r_rev.read()
                            self.assertEqual(r_rev.status, 200)
                        finally:
                            conn.close()

                        fb = json.loads(harness.run_cli(["feedback-list", "--json"]).stdout)
                        self.assertTrue(any("Cần mức P1 thôi" in (item.get("ceo_feedback_note") or "") for item in fb))
                        self.assertTrue(any("Superseded by v3" in (item.get("ceo_feedback_note") or "") for item in fb))

                        aud = json.loads(harness.run_cli(["audit-log", "--json"]).stdout)
                        cmds_seen = {row["command"] for row in aud}
                        self.assertTrue({"ai-triage-batch", "draft-attach", "draft-create", "draft-update", "draft-dismiss", "ceo-review"}.issubset(cmds_seen))
                    finally:
                        harness.stop_serve()
                finally:
                    forwarder.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_tdd_v43b_e2e_dual_token_and_send_policy(self) -> None:
        """TDD-V43B E2E: rotate-ai-tokens, policy-list, policy-check, 3-route draft-send, sec-digest [AUTO_SENT]."""
        server, gmail_state, gmail_url = start_loopback_gmail_server()
        try:
            with tempfile.TemporaryDirectory(prefix="eb_v43b_") as tmp:
                tmp_path = Path(tmp)
                harness = EmailBridgeHarness(tmp_path, gmail_base_url=gmail_url)
                forwarder = UnixToTcpForwarder(harness.socket_path)
                harness.allowed_origin = forwarder.origin
                try:
                    init_sum = harness.init_vault()
                    self.assertIn("ai_interactive_token", init_sum)
                    self.assertIn("ai_background_token", init_sum)
                    harness.start_serve()
                    try:
                        account_id, cookie, csrf = harness.ceo_login_and_complete_oauth(code="code_primary")
                    finally:
                        harness.stop_serve()

                    # Rotate both AI tokens offline and confirm OAuth account preservation
                    rot = subprocess.run(
                        [
                            str(harness.bin_path),
                            "rotate-ai-tokens",
                            "--key-file",
                            str(harness.key_file),
                            "--data-dir",
                            str(harness.data_dir),
                            "--role",
                            "both",
                        ],
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=30,
                    )
                    rot_json = json.loads(rot.stdout)
                    int_tok = str(rot_json["ai_interactive_token"])
                    bg_tok = str(rot_json["ai_background_token"])
                    self.assertTrue(int_tok.startswith("eb_ai_int_"))
                    self.assertTrue(bg_tok.startswith("eb_ai_bg_"))
                    self.assertEqual(rot_json["accounts_preserved"], 1)
                    self.assertNotEqual(int_tok, init_sum["ai_interactive_token"])
                    harness.ai_agent_token = bg_tok
                    tok_env = {
                        "AI_INTERACTIVE_TOKEN": int_tok,
                        "AI_BACKGROUND_TOKEN": bg_tok,
                        "AI_AGENT_TOKEN": bg_tok,
                    }

                    harness.start_serve()
                    try:
                        # Re-login CEO session after restart (existing OAuth account was preserved across rotate-ai-tokens)
                        st_log, hdrs_log, body_log = unix_http_request(
                            harness.socket_path,
                            "POST",
                            "/api/v1/auth/session",
                            headers={
                                "Origin": forwarder.origin,
                                "Sec-Fetch-Site": "same-origin",
                                "Tailscale-User-Login": TAILSCALE_CEO_USER,
                            },
                            json_body={"passphrase": CEO_PASSPHRASE},
                        )
                        self.assertEqual(st_log, 200)
                        csrf = json.loads(body_log)["csrf_token"]
                        cookie = re.search(r"eb_session=([^;\s]+)", hdrs_log.get("Set-Cookie", "")).group(1)
                        cookie = f"eb_session={cookie}"
                        ceo_hdrs = {
                            "Content-Type": "application/json",
                            "Cookie": cookie,
                            "Tailscale-User-Login": TAILSCALE_CEO_USER,
                            "Origin": forwarder.origin,
                            "Sec-Fetch-Site": "same-origin",
                            "X-CSRF-Token": csrf,
                        }

                        def ceo_call(method: str, path: str, body: dict[str, Any]) -> tuple[int, Any]:
                            conn = http.client.HTTPConnection("127.0.0.1", forwarder.port, timeout=15)
                            try:
                                conn.request(method, path, body=json.dumps(body).encode("utf-8"), headers=ceo_hdrs)
                                resp = conn.getresponse()
                                raw = resp.read().decode("utf-8")
                                return resp.status, json.loads(raw) if raw else None
                            finally:
                                conn.close()

                        st_wl, wl_rule = ceo_call(
                            "POST",
                            "/api/v1/ops/send-policies",
                            {"account_id": account_id, "rule_kind": "whitelist_domain", "pattern_or_slug": "partner.com"},
                        )
                        self.assertEqual(st_wl, 200)
                        self.assertEqual(wl_rule["max_per_hour"], 30)

                        st_sp, sp_rule = ceo_call(
                            "POST",
                            "/api/v1/ops/send-policies",
                            {
                                "account_id": account_id,
                                "rule_kind": "scheduled_profile",
                                "pattern_or_slug": "weekly-report",
                                "locked_to": ["ap@partner.com"],
                            },
                        )
                        self.assertEqual(st_sp, 200)

                        st_cc, _ = ceo_call("PUT", "/api/v1/ops/send-policies/chat-confirm", {"enabled": True})
                        self.assertEqual(st_cc, 200)

                        # 1. policy-list
                        plist = json.loads(
                            harness.run_cli(["policy-list", "--account", account_id, "--json"], env_extra=tok_env).stdout
                        )
                        self.assertTrue(plist["chat_confirm_enabled"])
                        self.assertEqual(len(plist["rules"]), 2)

                        body_file = tmp_path / "msg.txt"
                        body_file.write_text("Hello partner team", encoding="utf-8")

                        # 2. whitelist route via background token
                        dr_wl = json.loads(
                            harness.run_cli(
                                [
                                    "--token-role",
                                    "background",
                                    "draft-create",
                                    "--account",
                                    account_id,
                                    "--to",
                                    "Alice <alice@partner.com>",
                                    "--subject",
                                    "Whitelist Test",
                                    "--body-file",
                                    str(body_file),
                                    "--json",
                                ],
                                env_extra=tok_env,
                            ).stdout
                        )
                        chk_wl = json.loads(
                            harness.run_cli(
                                ["policy-check", "--approval-id", dr_wl["approval_id"], "--json"],
                                env_extra=tok_env,
                            ).stdout
                        )
                        self.assertTrue(chk_wl["eligibility"]["whitelist_eligible"])
                        sent_wl = json.loads(
                            harness.run_cli(
                                [
                                    "--token-role",
                                    "background",
                                    "draft-send",
                                    "--approval-id",
                                    dr_wl["approval_id"],
                                    "--route",
                                    "whitelist",
                                    "--json",
                                ],
                                env_extra=tok_env,
                            ).stdout
                        )
                        self.assertIsNotNone(sent_wl["gmail_sent_msg_id"])

                        # 3. scheduled_profile + duplicate cycle_key blocked (409)
                        for idx in (1, 2):
                            dr_sp = json.loads(
                                harness.run_cli(
                                    [
                                        "--token-role",
                                        "background",
                                        "draft-create",
                                        "--account",
                                        account_id,
                                        "--to",
                                        "ap@partner.com",
                                        "--subject",
                                        f"Weekly #{idx}",
                                        "--body-file",
                                        str(body_file),
                                        "--json",
                                    ],
                                    env_extra=tok_env,
                                ).stdout
                            )
                            res_sp = harness.run_cli(
                                [
                                    "--token-role",
                                    "background",
                                    "draft-send",
                                    "--approval-id",
                                    dr_sp["approval_id"],
                                    "--route",
                                    "scheduled_profile",
                                    "--rule-id",
                                    sp_rule["rule_id"],
                                    "--cycle-key",
                                    "2026-W50",
                                    "--json",
                                ],
                                expect_ok=(idx == 1),
                                env_extra=tok_env,
                            )
                            if idx == 1:
                                self.assertIsNotNone(json.loads(res_sp.stdout)["gmail_sent_msg_id"])
                            else:
                                self.assertNotEqual(res_sp.returncode, 0)
                                self.assertIn("409", res_sp.stderr)

                        # 4. chat_confirm_standard: background rejected 403, interactive succeeds after >=3s cooldown
                        dr_cc = json.loads(
                            harness.run_cli(
                                [
                                    "--token-role",
                                    "interactive",
                                    "draft-create",
                                    "--account",
                                    account_id,
                                    "--to",
                                    "guest@external.org",
                                    "--subject",
                                    "Chat Confirm E2E",
                                    "--body-file",
                                    str(body_file),
                                    "--json",
                                ],
                                env_extra=tok_env,
                            ).stdout
                        )
                        sha = dr_cc["content_sha256"]
                        res_bg_cc = harness.run_cli(
                            [
                                "--token-role",
                                "background",
                                "draft-send",
                                "--approval-id",
                                dr_cc["approval_id"],
                                "--route",
                                "chat_confirm_standard",
                                "--expected-sha256",
                                sha,
                                "--json",
                            ],
                            expect_ok=False,
                            env_extra=tok_env,
                        )
                        self.assertNotEqual(res_bg_cc.returncode, 0)
                        self.assertIn("non_interactive_denied", res_bg_cc.stderr)

                        time.sleep(3.5)
                        res_int_cc = json.loads(
                            harness.run_cli(
                                [
                                    "--token-role",
                                    "interactive",
                                    "draft-send",
                                    "--approval-id",
                                    dr_cc["approval_id"],
                                    "--route",
                                    "chat_confirm_standard",
                                    "--expected-sha256",
                                    sha,
                                    "--json",
                                ],
                                env_extra=tok_env,
                            ).stdout
                        )
                        self.assertIsNotNone(res_int_cc["gmail_sent_msg_id"])

                        # 5. sec-digest surfaces [AUTO_SENT]
                        digest = json.loads(
                            harness.run_cli(["sec-digest", "--json"], env_extra=tok_env).stdout
                        )
                        self.assertTrue(any("[AUTO_SENT]" in ln for ln in digest["lines"]))
                    finally:
                        harness.stop_serve()
                finally:
                    forwarder.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_tdd_e06_clippy_and_zero_secret_scan(self) -> None:
        """TDD-E06: cargo clippy --workspace --all-targets -- -D warnings, zero-secret scan, cargo-audit status."""
        cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
        self.assertTrue(Path(cargo_bin).exists() or shutil.which("cargo"), "cargo binary not found")

        env = os.environ.copy()
        cargo_dir = str(Path.home() / ".cargo" / "bin")
        if cargo_dir not in env.get("PATH", ""):
            env["PATH"] = f"{cargo_dir}:{env.get('PATH', '')}"

        clippy = subprocess.run(
            [cargo_bin, "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
            cwd=str(LAB_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(
            clippy.returncode,
            0,
            f"cargo clippy failed:\nSTDOUT:\n{clippy.stdout}\nSTDERR:\n{clippy.stderr}",
        )

        # Zero-secret scan across crates/, web/src/, cli/, deploy/
        findings: list[str] = []
        scan_roots = [
            LAB_ROOT / "crates",
            LAB_ROOT / "web" / "src",
            LAB_ROOT / "cli",
            LAB_ROOT / "deploy",
        ]
        for root in scan_roots:
            if not root.exists():
                continue
            for file_path in sorted(root.rglob("*")):
                if not file_path.is_file():
                    continue
                if file_path.suffix in {".png", ".jpg", ".woff2", ".lock"}:
                    continue
                text = file_path.read_text(encoding="utf-8", errors="replace")
                rel = file_path.relative_to(LAB_ROOT).as_posix()

                # Check high-confidence real credential patterns across ALL files
                for label, pattern in ANY_FILE_CREDENTIAL_REGEXES:
                    if pattern.search(text):
                        findings.append(f"{rel}: matched {label}")

                # Check production files (excluding crates/*/tests/ and #[cfg(test)] blocks)
                is_test_file = "/tests/" in f"/{rel}"
                if not is_test_file:
                    prod_text = (
                        _strip_rust_cfg_test_modules(text)
                        if file_path.suffix == ".rs"
                        else text
                    )
                    for label, pattern in PROD_SECRET_REGEXES:
                        if pattern.search(prod_text):
                            findings.append(f"{rel} (prod): matched {label}")

        self.assertEqual(findings, [], f"Hardcoded secret patterns found: {findings}")

        # Report cargo-audit availability honestly
        audit_check = subprocess.run(
            [cargo_bin, "audit", "--version"],
            cwd=str(LAB_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if audit_check.returncode == 0:
            audit_run = subprocess.run(
                [cargo_bin, "audit"],
                cwd=str(LAB_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            print(f"[TDD-E06] CARGO_AUDIT_STATUS=ran (exit={audit_run.returncode})")
            self.assertEqual(
                audit_run.returncode,
                0,
                f"cargo audit failed:\n{audit_run.stdout}\n{audit_run.stderr}",
            )
        else:
            print("[TDD-E06] CARGO_AUDIT_STATUS=not installed on host")


if __name__ == "__main__":
    unittest.main(verbosity=2)
