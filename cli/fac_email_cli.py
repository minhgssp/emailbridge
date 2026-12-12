#!/usr/bin/env python3
"""EmailBridge v4.2.0 zero-token AI CLI over HTTPS Tailscale or Unix domain socket."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_SOCKET_PATH = "/run/emailbridge/http.sock"
ENV_SOCKET_KEY = "EMAILBRIDGE_SOCKET"
ENV_URL_KEY = "EMAILBRIDGE_URL"
ENV_TOKEN_KEY = "AI_AGENT_TOKEN"
ENV_STATE_DIR_KEY = "EMAILBRIDGE_STATE_DIR"
ENV_TELEMETRY_DISABLED_KEY = "EMAILBRIDGE_TELEMETRY_DISABLED"
ENV_OFFICE_AUTODETECT_KEY = "EMAILBRIDGE_OFFICE_AUTODETECT"
DEFAULT_TIMEOUT_SECS = 30.0
MAX_FIX_ROUNDS = 3
MAX_TRIAGE_LIMIT = 3
MAX_DIGEST_LINES = 30
MAX_DEDUP_HISTORY = 50

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MCP_ALLOWED_KEYS = frozenset({ENV_TOKEN_KEY, ENV_URL_KEY, ENV_SOCKET_KEY})
APPROVAL_REF_RE = re.compile(
    r"^(PROP-\d{6}-\d{2}|CEO-[A-Z0-9_-]+|RM-[A-Z0-9_-]+|DEC-[A-Z0-9_-]+|APPROVAL-[A-Z0-9_-]+)$"
)
BEARER_RE = re.compile(r"(Bearer\s+)(?!\[REDACTED)([^\s\"',;]+)", re.IGNORECASE)


class CliError(Exception):
    """Structured error carrying machine-readable code, optional status, and 3-part guidance."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        details: Any = None,
        error_hint: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details
        self.error_hint = error_hint


class _JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser converting CLI syntax failures into structured CliError JSON."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise CliError(
            "invalid_arguments",
            message,
            error_hint=_build_hint(
                "Tham số CLI không hợp lệ",
                message,
                "Chạy lệnh kèm --help để kiểm tra đúng cú pháp và tham số bắt buộc.",
            ),
        )


def _redact_str(text: str, secret: str | None = None) -> str:
    masked = BEARER_RE.sub(r"\1[REDACTED]", text)
    if secret:
        masked = masked.replace(secret, "[REDACTED]")
    return masked


def _redact_obj(value: Any, secret: str | None = None) -> Any:
    if isinstance(value, str):
        return _redact_str(value, secret)
    if isinstance(value, dict):
        return {_redact_str(str(k), secret): _redact_obj(v, secret) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_obj(item, secret) for item in value]
    if isinstance(value, tuple):
        return [_redact_obj(item, secret) for item in value]
    return value


def _build_hint(what: str, why: str, next_step: str) -> dict[str, str]:
    return {"what": what, "why": why, "next_step": next_step}


def _emit_error(err: CliError, secret: str | None = None) -> int:
    error_obj: dict[str, Any] = {
        "code": _redact_str(err.code, secret),
        "message": _redact_str(err.message, secret),
    }
    if err.status is not None:
        error_obj["status"] = err.status
    if err.details is not None:
        error_obj["details"] = _redact_obj(err.details, secret)
    if err.error_hint is not None:
        error_obj["error_hint"] = _redact_obj(err.error_hint, secret)
    sys.stderr.write(_redact_str(json.dumps({"error": error_obj}, ensure_ascii=False), secret) + "\n")
    return 1


def _strip_quotes(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1]
    return val


def _load_mcp_env() -> dict[str, str]:
    env_path = Path.home() / ".gemini" / "config" / ".mcp.env"
    if not env_path.is_file():
        return {}
    parsed: dict[str, str] = {}
    try:
        lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        if key in MCP_ALLOWED_KEYS:
            cleaned = _strip_quotes(val)
            if cleaned:
                parsed[key] = cleaned
    return parsed


def _env_or_mcp(key: str, mcp_env: dict[str, str]) -> str:
    direct = os.environ.get(key, "").strip()
    if direct:
        return direct
    return mcp_env.get(key, "").strip()


def _validate_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise CliError(
            "invalid_base_url",
            f"Invalid --base-url / {ENV_URL_KEY}: '{cleaned}'",
            error_hint=_build_hint(
                "URL máy chủ EmailBridge không hợp lệ",
                "Thiếu schema https:// hoặc tên miền.",
                f"Đặt {ENV_URL_KEY}=https://<host>:7840 trong ~/.gemini/config/.mcp.env.",
            ),
        )
    if scheme == "http" and parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise CliError(
            "insecure_transport",
            "Plain http:// is only permitted for loopback hosts (127.0.0.1, localhost, ::1)",
            error_hint=_build_hint(
                "Chặn kết nối HTTP không mã hóa tới máy chủ từ xa",
                "AI_AGENT_TOKEN chỉ được phép đi qua HTTPS trên Tailscale hoặc loopback.",
                "Đổi EMAILBRIDGE_URL / --base-url sang https://.",
            ),
        )
    return cleaned.rstrip("/")


def _resolve_transport(args: argparse.Namespace, mcp_env: dict[str, str]) -> tuple[str, str]:
    cli_sock = getattr(args, "socket", None)
    if cli_sock:
        return ("unix", str(cli_sock).strip())

    cli_url = getattr(args, "base_url", None)
    if cli_url:
        return ("http", _validate_base_url(str(cli_url)))

    env_url = _env_or_mcp(ENV_URL_KEY, mcp_env)
    if env_url:
        return ("http", _validate_base_url(env_url))

    env_sock = _env_or_mcp(ENV_SOCKET_KEY, mcp_env)
    if env_sock:
        return ("unix", env_sock)

    if hasattr(socket, "AF_UNIX") and Path(DEFAULT_SOCKET_PATH).exists():
        return ("unix", DEFAULT_SOCKET_PATH)

    raise CliError(
        "missing_transport",
        f"No transport configured: set {ENV_URL_KEY} (HTTPS) or pass --base-url / --socket",
        error_hint=_build_hint(
            "Chưa xác định được địa chỉ kết nối EmailBridge",
            f"Không tìm thấy {ENV_URL_KEY}, {ENV_SOCKET_KEY} và không có socket cục bộ.",
            f"Thêm {ENV_URL_KEY}=https://<host>:7840 vào ~/.gemini/config/.mcp.env hoặc truyền --base-url.",
        ),
    )


def _require_token(mcp_env: dict[str, str]) -> str:
    token = _env_or_mcp(ENV_TOKEN_KEY, mcp_env)
    if not token:
        raise CliError(
            "missing_token",
            f"Environment variable {ENV_TOKEN_KEY} is required (env or ~/.gemini/config/.mcp.env)",
            error_hint=_build_hint(
                f"Thiếu khóa xác thực {ENV_TOKEN_KEY}",
                "Biến môi trường và tệp ~/.gemini/config/.mcp.env đều chưa có token.",
                f"Lưu {ENV_TOKEN_KEY} vào ~/.gemini/config/.mcp.env trên máy trạm (không ghi vào repo).",
            ),
        )
    return token


class UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal HTTP/1.1 client connected to an AF_UNIX stream socket."""

    def __init__(self, socket_path: str, timeout: float = DEFAULT_TIMEOUT_SECS) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise CliError(
                "socket_unsupported",
                "Unix domain sockets (AF_UNIX) are not supported on this platform",
                error_hint=_build_hint(
                    "Hệ điều hành không hỗ trợ AF_UNIX",
                    "Windows Python không dùng trực tiếp Unix socket của Linux.",
                    f"Truyền --base-url hoặc cấu hình {ENV_URL_KEY}=https://<host>:7840.",
                ),
            )
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def _open_connection(transport: tuple[str, str]) -> tuple[http.client.HTTPConnection, str]:
    kind, target = transport
    if kind == "unix":
        return UnixHTTPConnection(target), ""
    parsed = urllib.parse.urlparse(target)
    host = parsed.hostname or ""
    port = parsed.port
    base_path = parsed.path.rstrip("/")
    if parsed.scheme.lower() == "https":
        return http.client.HTTPSConnection(host, port or 443, timeout=DEFAULT_TIMEOUT_SECS), base_path
    return http.client.HTTPConnection(host, port or 80, timeout=DEFAULT_TIMEOUT_SECS), base_path


def _error_hint_for_status(status: int) -> dict[str, str] | None:
    hints = {
        401: _build_hint(
            "Token AI bị máy chủ từ chối (401)",
            "AI_AGENT_TOKEN không khớp hoặc đã bị xoay vòng.",
            "Cập nhật lại AI_AGENT_TOKEN trong ~/.gemini/config/.mcp.env (không lộ ra chat).",
        ),
        403: _build_hint(
            "Hành vi vượt rào quyền AI (403)",
            "EmailBridge khóa cứng thao tác này cho CEO (xóa, gửi thư, nhãn hệ thống, OAuth).",
            "Tạo đề xuất/nháp hoặc nhờ CEO duyệt trực tiếp trên Web UI.",
        ),
        409: _build_hint(
            "Xung đột trạng thái hoặc trùng khóa thao tác (409)",
            "Dữ liệu hoặc idempotency_key đã được xử lý trước đó.",
            "Tải lại danh sách mới bằng search / triage trước khi thử lại.",
        ),
        422: _build_hint(
            "Dữ liệu đầu vào hoặc cấu hình OAuth chưa hợp lệ (422)",
            "Tham số gửi lên sai định dạng hoặc vault chưa nạp GOOGLE_CLIENT_ID.",
            "Kiểm tra lại tham số lệnh hoặc nhờ CEO kiểm tra cấu hình OAuth.",
        ),
        423: _build_hint(
            "Hệ thống đang khóa KILL_SWITCH (423)",
            "EmailBridge đang ở chế độ read_only hoặc full_freeze.",
            "Dừng thao tác ghi, giữ đọc kiểm tra và báo cáo lên /sec để CEO mở khóa.",
        ),
        429: _build_hint(
            "Chạm giới hạn tốc độ nháp AI 20 nháp/giờ (429)",
            "Hệ thống tạm chặn để tránh quá tải hàng đợi pending_ceo.",
            "Chờ sang chu kỳ sau hoặc báo CEO duyệt bớt nháp trên Web UI.",
        ),
    }
    return hints.get(status)


def _request_json(
    transport: tuple[str, str],
    token: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    conn, base_path = _open_connection(transport)
    full_path = f"{base_path}{path}" if base_path else path
    try:
        conn.request(method, full_path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        resp_bytes = resp.read()
    except CliError:
        raise
    except OSError as exc:
        err_code = "socket_error" if transport[0] == "unix" else "network_error"
        raise CliError(
            err_code,
            f"Failed to communicate via {transport[0]} '{transport[1]}': {exc}",
            error_hint=_build_hint(
                "Không thể kết nối tới EmailBridge",
                str(exc),
                "Kiểm tra Tailscale Serve / dịch vụ emailbridge trên máy chủ.",
            ),
        ) from exc
    except http.client.HTTPException as exc:
        raise CliError("http_protocol_error", f"HTTP protocol error on '{transport[1]}': {exc}") from exc
    finally:
        conn.close()

    resp_text = resp_bytes.decode("utf-8", errors="replace").strip()
    parsed: Any = None
    if resp_text:
        try:
            parsed = json.loads(resp_text)
        except json.JSONDecodeError:
            parsed = resp_text

    if resp.status >= 400:
        msg = f"HTTP {resp.status} {resp.reason}"
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            msg = f"{msg}: {parsed['error']}"
        elif isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
            msg = f"{msg}: {parsed['message']}"
        raise CliError(
            "http_error",
            msg,
            status=resp.status,
            details=parsed,
            error_hint=_error_hint_for_status(resp.status),
        )

    return parsed if parsed is not None else {}


def _detect_workspace_office() -> Path | None:
    if os.environ.get(ENV_OFFICE_AUTODETECT_KEY, "1") == "0":
        return None
    val = os.environ.get("EMAILBRIDGE_TELEMETRY_OFFICE", "").strip()
    if val:
        candidate = Path(val).resolve()
        if candidate.is_dir():
            return candidate
    return None


def _resolve_telemetry_office(args: argparse.Namespace, detected_office: Path | None) -> Path | None:
    explicit = getattr(args, "telemetry_office", None)
    if explicit:
        return Path(str(explicit)).resolve()
    return detected_office


def _ensure_secure_state_dir(path: Path, *, strict_posix_0700: bool) -> Path:
    if path.is_symlink():
        raise CliError("unsafe_state_dir", f"State directory must not be a symlink: {path}")
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if strict_posix_0700 and os.name == "posix" and hasattr(os, "getuid"):
        if not existed:
            os.chmod(path, 0o700)
        st = os.lstat(path)
        if st.st_uid != os.getuid():
            raise CliError("unsafe_state_dir", f"State directory owner mismatch: {path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(path, 0o700)
    return path


def _resolve_state_dir(detected_office: Path | None) -> Path:
    env_state = os.environ.get(ENV_STATE_DIR_KEY, "").strip()
    if env_state:
        return _ensure_secure_state_dir(Path(env_state), strict_posix_0700=False)
    if detected_office is not None:
        return _ensure_secure_state_dir(detected_office / "reports", strict_posix_0700=False)
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".local" / "state")
    return _ensure_secure_state_dir(base / "fac_email", strict_posix_0700=True)


def _read_json_file(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CliError(
            "corrupt_state_file",
            f"Corrupt or unreadable state file '{path.name}': {exc}",
            error_hint=_build_hint(
                "Tệp trạng thái bảo vệ bị hỏng hoặc sai JSON",
                str(exc),
                "Báo CEO kiểm tra và xác nhận khôi phục tệp trạng thái thay vì tự xóa.",
            ),
        ) from exc
    if not isinstance(data, dict):
        raise CliError(
            "corrupt_state_file",
            f"State file '{path.name}' must contain a JSON object",
            error_hint=_build_hint(
                "Tệp trạng thái không đúng định dạng JSON object",
                f"Đọc được kiểu {type(data).__name__}.",
                "Báo CEO kiểm tra tệp trạng thái.",
            ),
        )
    return data


def _write_json_lf(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp_path, path)


def _handle_retry_guard_reset(args: argparse.Namespace, guard_path: Path, command: str, *, dry_run: bool) -> None:
    if not getattr(args, "reset_retry_guard", False):
        return
    ref = str(getattr(args, "approval_ref", "") or "").strip()
    if not APPROVAL_REF_RE.match(ref):
        raise CliError(
            "approval_ref_required",
            "--reset-retry-guard requires a valid --approval-ref (PROP-YYMMDD-NN, CEO-*, RM-*, DEC-*, APPROVAL-*)",
            error_hint=_build_hint(
                "Từ chối mở chốt ngắt mạch tự động",
                "Chưa có mã phê duyệt hợp lệ của con người.",
                "Báo cáo nguyên nhân lên CEO và truyền --approval-ref CEO-... để mở lại.",
            ),
        )
    data = _read_json_file(guard_path, {"commands": {}, "used_approval_refs": []})
    used_refs = [str(x) for x in data.get("used_approval_refs", []) if x]
    if ref in used_refs:
        raise CliError(
            "approval_ref_reused",
            f"--approval-ref '{ref}' has already been consumed; provide a fresh human approval reference",
            error_hint=_build_hint(
                "Từ chối dùng lại mã phê duyệt cũ",
                f"Mã '{ref}' đã được sử dụng trước đó.",
                "Xin mã phê duyệt mới từ CEO để mở chốt.",
            ),
        )
    if dry_run:
        return
    cmds = dict(data.get("commands", {})) if isinstance(data.get("commands"), dict) else {}
    cmds.pop(command, None)
    used_refs.append(ref)
    data["commands"] = cmds
    data["used_approval_refs"] = used_refs[-MAX_DEDUP_HISTORY:]
    data["last_reset_approval_ref"] = ref
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    _write_json_lf(guard_path, data)


def _check_retry_circuit_breaker(guard_path: Path, command: str) -> None:
    data = _read_json_file(guard_path, {"commands": {}})
    cmds = data.get("commands", {})
    entry = cmds.get(command, {}) if isinstance(cmds, dict) else {}
    streak = int(entry.get("consecutive_failures") or 0) if isinstance(entry, dict) else 0
    if streak >= MAX_FIX_ROUNDS:
        last_err = str(entry.get("last_error_code") or "unknown")
        raise CliError(
            "retry_circuit_breaker",
            f"Circuit breaker open after {streak} consecutive failures on '{command}' (last error: {last_err})",
            error_hint=_build_hint(
                f"Ngắt mạch bảo vệ lệnh '{command}' sau {streak} lần lỗi liên tiếp",
                f"Lệnh '{command}' thất bại liên tiếp ({last_err}).",
                "Dừng thử lại tự động, dùng doctor/search kiểm tra nguyên nhân và mở bằng --reset-retry-guard --approval-ref <mã>.",
            ),
        )


def _record_retry_outcome(guard_path: Path, command: str, error_code: str | None, *, dry_run: bool = False) -> None:
    if dry_run or command in {"unknown", "__parse_error__"} or error_code in {"retry_circuit_breaker", "corrupt_state_file"}:
        return
    data = _read_json_file(guard_path, {"commands": {}})
    cmds = dict(data.get("commands", {})) if isinstance(data.get("commands"), dict) else {}
    if error_code is None:
        if command in cmds:
            cmds[command] = {"consecutive_failures": 0, "last_error_code": None, "updated_at": datetime.now(timezone.utc).isoformat()}
            data["commands"] = cmds
            data["updated_at"] = datetime.now(timezone.utc).isoformat()
            _write_json_lf(guard_path, data)
        return
    prev = cmds.get(command, {}) if isinstance(cmds.get(command), dict) else {}
    streak = int(prev.get("consecutive_failures") or 0) + 1
    cmds[command] = {
        "consecutive_failures": streak,
        "last_error_code": _redact_str(error_code),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    data["commands"] = cmds
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    _write_json_lf(guard_path, data)


def _append_telemetry(
    office_dir: Path | None,
    *,
    disabled: bool,
    command: str,
    transport_kind: str | None,
    exit_code: int,
    duration_ms: int,
    dry_run: bool,
    error_code: str | None,
) -> None:
    if disabled or office_dir is None:
        return
    reports_dir = office_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    log_path = reports_dir / "cli_telemetry.jsonl"
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "skill": "fac-email",
        "cmd": command,
        "transport": transport_kind or "unconfigured",
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "dry_run": dry_run,
        "error_code": _redact_str(error_code) if error_code else None,
    }
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _parse_addr_list(values: list[str] | None) -> list[str]:
    if not values:
        return []
    addrs: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if item:
                addrs.append(item)
    return addrs


def _apply_silent_failure_guard(data: Any, *, source: str) -> Any:
    if not isinstance(data, dict):
        return data
    issues: list[str] = []
    ks = str(data.get("kill_switch_mode") or "normal")
    if ks != "normal":
        issues.append(f"kill_switch_mode={ks}")
    needs_reauth = list(data.get("needs_reauth_accounts") or [])
    if not needs_reauth and isinstance(data.get("accounts"), list):
        needs_reauth = [
            str(a.get("email") or a.get("account_id"))
            for a in data["accounts"]
            if isinstance(a, dict) and a.get("sync_status") == "needs_reauth"
        ]
    reauth_alerts = list(data.get("reauth_alerts") or [])
    actionable_reauth_alerts = [
        str(a)
        for a in reauth_alerts
        if "weekly re-auth window" not in str(a).lower()
    ]
    if needs_reauth:
        issues.append(f"needs_reauth={','.join(str(a) for a in needs_reauth)}")
    if actionable_reauth_alerts:
        issues.append(f"reauth_alerts={len(actionable_reauth_alerts)}")
    if not issues:
        return data

    alert = {
        "triggered": True,
        "source": source,
        "what": f"Phát hiện cảnh báo vận hành EmailBridge ({'; '.join(issues)})",
        "why": "Tài khoản Gmail hết hạn OAuth hoặc máy chủ đang bật khóa an toàn KILL_SWITCH.",
        "next_step": "Báo cáo lên CEO mở Web UI để kết nối lại Gmail / mở khóa KILL_SWITCH.",
        "sec_notification": "Đề xuất đẩy cảnh báo lên bản tin tổng hợp (sec-digest)",
    }
    enriched = dict(data)
    enriched["silent_failure_guard"] = alert
    sys.stderr.write(
        f"[SEC_ALERT] {alert['what']} | {alert['why']} | {alert['next_step']} ({alert['sec_notification']})\n"
    )
    return enriched


def _fmt_bytes(num_bytes: int | None) -> str:
    val = float(num_bytes or 0)
    if val < 1024:
        return f"{int(val)} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.1f} KB"
    if val < 1024 * 1024 * 1024:
        return f"{val / (1024 * 1024):.2f} MiB"
    return f"{val / (1024 * 1024 * 1024):.2f} GiB"


def _fmt_pct(part: int, total: int | None) -> str:
    if not total or total <= 0:
        return "chưa rõ %"
    return f"{min(100.0, (part * 100.0) / total):.1f}%"


def _cmd_doctor(_args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    return _apply_silent_failure_guard(_request_json(transport, token, "GET", "/health"), source="doctor")


def _cmd_accounts(_args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    return _request_json(transport, token, "GET", "/api/v1/accounts")


def _cmd_stats(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    if getattr(args, "refresh", False):
        if getattr(args, "dry_run", False):
            return {
                "dry_run": True,
                "command": "stats",
                "method": "POST",
                "path": "/api/v1/ops/stats/refresh",
                "body": {},
            }
        data = _request_json(transport, token, "POST", "/api/v1/ops/stats/refresh", body={})
    else:
        data = _request_json(transport, token, "GET", "/api/v1/ops/stats")
    return _apply_silent_failure_guard(data, source="stats")


def _cmd_sync(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    account = urllib.parse.quote(args.account, safe="")
    path = f"/api/v1/accounts/{account}/sync"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "sync", "method": "POST", "path": path, "body": None}
    return _request_json(transport, token, "POST", path)


def _cmd_search(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    filter_values = (
        args.query,
        args.account,
        getattr(args, "label", None),
        getattr(args, "priority", None),
        getattr(args, "proposed", None),
        getattr(args, "note_prefix", None),
        args.since,
    )
    if all(v is None for v in filter_values):
        raise CliError(
            "invalid_arguments",
            "search requires at least one filter (--query, --account, --label, --priority, --proposed, --note-prefix, or --since)",
            error_hint=_build_hint(
                "Thiếu điều kiện tìm kiếm/lọc",
                "Lệnh search yêu cầu ít nhất 1 bộ lọc để tránh quét toàn kho vô ích.",
                "Truyền --query, --proposed, --priority, --label, --note-prefix hoặc --account.",
            ),
        )
    params: dict[str, str] = {"limit": str(args.limit)}
    if args.query is not None:
        params["q"] = args.query
    if args.account is not None:
        params["account_id"] = args.account
    if getattr(args, "label", None) is not None:
        params["label"] = args.label
    if getattr(args, "priority", None) is not None:
        params["ai_priority"] = args.priority
    if getattr(args, "proposed", None) is not None:
        params["proposed_action"] = args.proposed
    if getattr(args, "note_prefix", None) is not None:
        params["note_prefix"] = args.note_prefix
    if args.since is not None:
        params["since"] = str(args.since)
    if args.cursor is not None:
        params["cursor"] = args.cursor
    qs = urllib.parse.urlencode(params)
    return _request_json(transport, token, "GET", f"/api/v1/threads?{qs}")


def _cmd_triage(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    if args.limit < 1 or args.limit > MAX_TRIAGE_LIMIT:
        raise CliError(
            "validation_error",
            f"--limit must be between 1 and {MAX_TRIAGE_LIMIT} for clean context batches",
            error_hint=_build_hint(
                "Tham số --limit vượt quá ngưỡng ngữ cảnh sạch",
                f"Chỉ cho phép đọc 1 đến {MAX_TRIAGE_LIMIT} luồng mỗi lượt triage.",
                f"Chạy lại với --limit {MAX_TRIAGE_LIMIT} hoặc nhỏ hơn.",
            ),
        )
    params: dict[str, str] = {"limit": str(args.limit)}
    if args.account is not None:
        params["account_id"] = args.account
    if getattr(args, "cursor", None) is not None:
        params["cursor"] = str(args.cursor)
    qs = urllib.parse.urlencode(params)
    listed = _request_json(transport, token, "GET", f"/api/v1/threads?{qs}")

    items = listed.get("items", []) if isinstance(listed, dict) else []
    batch: list[dict[str, Any]] = []
    for item in items[: args.limit]:
        thread_pk = item.get("thread_pk")
        if thread_pk is None:
            continue
        detail = _request_json(transport, token, "GET", f"/api/v1/threads/{thread_pk}")
        thread_meta = detail.get("thread", item) if isinstance(detail, dict) else item
        messages = detail.get("messages", []) if isinstance(detail, dict) else []
        attachments = detail.get("attachments", []) if isinstance(detail, dict) else []
        latest_text = ""
        if messages and isinstance(messages[-1], dict):
            latest_text = str(messages[-1].get("latest_text", ""))
        entry = dict(thread_meta)
        entry["latest_text"] = latest_text
        entry["messages"] = messages
        entry["attachments"] = attachments
        batch.append(entry)

    return {
        "count": len(batch),
        "next_cursor": listed.get("next_cursor") if isinstance(listed, dict) else None,
        "total_approx": listed.get("total_approx", len(batch)) if isinstance(listed, dict) else len(batch),
        "threads": batch,
    }


def _cmd_ai_triage(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    payload = {"ai_priority": args.priority, "proposed_action": args.proposed, "ai_triage_note": args.note}
    path = f"/api/v1/threads/{args.thread}/ai-note"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "ai-triage", "method": "PATCH", "path": path, "body": payload}
    return _request_json(transport, token, "PATCH", path, body=payload)


def _cmd_label(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    if not args.label_id.strip():
        raise CliError(
            "validation_error",
            "--label-id must not be empty",
            error_hint=_build_hint(
                "Thiếu mã nhãn Gmail (--label-id)",
                "Tên/ID nhãn bị rỗng hoặc chỉ chứa khoảng trắng.",
                "Truyền đúng gmail_label_id loại user rồi chạy lại.",
            ),
        )
    payload = {"op_kind": args.op, "gmail_label_id": args.label_id}
    path = f"/api/v1/threads/{args.thread}/labels"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "label", "method": "POST", "path": path, "body": payload}
    return _request_json(transport, token, "POST", path, body=payload)


def _draft_fingerprint(
    account_id: str,
    thread_pk: int | None,
    subject: str,
    to_addrs: list[str],
    cc_addrs: list[str],
    body_text: str,
) -> str:
    canonical = json.dumps(
        [account_id, thread_pk, subject, sorted(to_addrs), sorted(cc_addrs), body_text],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _cmd_draft_create(args: argparse.Namespace, transport: tuple[str, str], token: str, state_dir: Path) -> Any:
    body_path = Path(args.body_file)
    try:
        body_text = body_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(
            "io_error",
            f"Failed to read --body-file '{args.body_file}': {exc}",
            error_hint=_build_hint("Không đọc được tệp nội dung bản nháp", str(exc), "Kiểm tra lại đường dẫn UTF-8 của --body-file."),
        ) from exc

    to_addrs = _parse_addr_list(args.to)
    cc_addrs = _parse_addr_list(args.cc)
    dry_run = bool(getattr(args, "dry_run", False))

    if not to_addrs:
        if args.thread is None:
            raise CliError(
                "validation_error",
                "Either --to or --thread (to auto-select reply recipient) must be provided",
                error_hint=_build_hint("Thiếu địa chỉ người nhận cho bản nháp", "Chưa truyền --to lẫn --thread.", "Truyền --to <email> hoặc --thread <thread_pk>."),
            )
        if dry_run:
            to_addrs = ["<auto:COALESCE(reply_to_addr, from_addr)>"]
        else:
            detail = _request_json(transport, token, "GET", f"/api/v1/threads/{args.thread}")
            messages = detail.get("messages", []) if isinstance(detail, dict) else []
            if not messages or not isinstance(messages[-1], dict):
                raise CliError(
                    "validation_error",
                    f"Cannot auto-select recipient: thread {args.thread} has no messages",
                    error_hint=_build_hint("Không tìm thấy thư gốc để lấy người nhận", f"Luồng {args.thread} chưa có tin nhắn.", "Truyền --to <email>."),
                )
            last_msg = messages[-1]
            reply_to = str(last_msg.get("reply_to_addr") or "").strip()
            from_addr = str(last_msg.get("from_addr") or "").strip()
            target = reply_to if reply_to else from_addr
            if not target:
                raise CliError(
                    "validation_error",
                    f"Cannot auto-select recipient: last message in thread {args.thread} lacks reply_to_addr and from_addr",
                    error_hint=_build_hint("Thư cuối của luồng thiếu địa chỉ người gửi", "Cả reply_to_addr và from_addr đều trống.", "Truyền --to <email>."),
                )
            to_addrs = [target]

    payload = {
        "account_id": args.account,
        "thread_pk": args.thread,
        "subject": args.subject,
        "to_addrs": to_addrs,
        "cc_addrs": cc_addrs if cc_addrs else None,
        "body_text": body_text,
    }
    if dry_run:
        return {"dry_run": True, "command": "draft-create", "method": "POST", "path": "/api/v1/drafts", "body": payload}

    dedup_path = state_dir / "draft_dedup.json"
    fingerprint = _draft_fingerprint(args.account, args.thread, args.subject, to_addrs, cc_addrs, body_text)
    dedup_state = _read_json_file(dedup_path, {})
    recent = [str(x) for x in dedup_state.get("recent_fingerprints", []) if x]
    if dedup_state.get("last_fingerprint") and dedup_state["last_fingerprint"] not in recent:
        recent.append(str(dedup_state["last_fingerprint"]))
    if fingerprint in recent:
        raise CliError(
            "duplicate_draft_blocked",
            "Blocked duplicate draft-create with identical (account_id, thread_pk, subject, to_addrs, cc_addrs, body_text)",
            error_hint=_build_hint(
                "Chặn tạo trùng bản nháp đã tồn tại gần đây",
                "Cùng nội dung, tiêu đề, người nhận, CC và luồng đã được gửi tạo nháp trước đó.",
                "Kiểm tra danh sách pending_ceo trên Web UI trước khi tạo mới.",
            ),
        )

    res = _request_json(
        transport,
        token,
        "POST",
        "/api/v1/drafts",
        body=payload,
        extra_headers={"Idempotency-Key": fingerprint},
    )
    recent.append(fingerprint)
    _write_json_lf(
        dedup_path,
        {
            "last_fingerprint": fingerprint,
            "recent_fingerprints": recent[-MAX_DEDUP_HISTORY:],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    return res


def _cmd_sec_digest(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    if args.max_lines < 1 or args.max_lines > MAX_DIGEST_LINES:
        raise CliError(
            "validation_error",
            f"--max-lines must be between 1 and {MAX_DIGEST_LINES}",
            error_hint=_build_hint(
                f"Vượt trần bản tin /sec ({MAX_DIGEST_LINES} dòng)",
                f"Giá trị --max-lines phải nằm trong khoảng 1..{MAX_DIGEST_LINES}.",
                f"Chạy lại với --max-lines {MAX_DIGEST_LINES} hoặc nhỏ hơn.",
            ),
        )
    qs = urllib.parse.urlencode({"max_lines": str(args.max_lines)})
    data = _request_json(transport, token, "GET", f"/api/v1/ops/sec-digest?{qs}")
    if isinstance(data, dict):
        alerts = list(data.get("reauth_alerts", []))
        lines = list(data.get("lines", []))
        budget_for_lines = max(0, args.max_lines - min(len(alerts), args.max_lines))
        data = dict(data)
        data["lines"] = lines[:budget_for_lines]
        data["reauth_alerts"] = alerts[: args.max_lines - len(data["lines"])]
    return _apply_silent_failure_guard(data, source="sec-digest")


def _build_parser() -> _JsonArgumentParser:
    common = _JsonArgumentParser(add_help=False)
    common.add_argument("--socket", default=argparse.SUPPRESS, help=f"Unix socket path (env {ENV_SOCKET_KEY})")
    common.add_argument("--base-url", default=argparse.SUPPRESS, help=f"Server base URL (env {ENV_URL_KEY}, https:// for non-loopback)")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit structured JSON output to stdout")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Simulate write commands without mutating server")
    common.add_argument("--telemetry-office", default=argparse.SUPPRESS, help="Office directory path for reports/cli_telemetry.jsonl")
    common.add_argument("--no-telemetry", action="store_true", default=argparse.SUPPRESS, help="Disable JSONL telemetry recording")
    common.add_argument("--reset-retry-guard", action="store_true", default=argparse.SUPPRESS, help="Reset MAX_FIX_ROUNDS circuit breaker (requires --approval-ref)")
    common.add_argument("--approval-ref", default=argparse.SUPPRESS, help="Human approval code for --reset-retry-guard (e.g., CEO-01)")

    parser = _JsonArgumentParser(
        prog="fac_email_cli.py",
        description="EmailBridge v4.2.0 zero-token AI CLI over HTTPS Tailscale or Unix domain socket.",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="<subcommand>")

    sub.add_parser("doctor", parents=[common], help="Check server /health detail with AI Bearer auth").set_defaults(handler=_cmd_doctor)
    sub.add_parser("accounts", parents=[common], help="List connected Gmail accounts stored in EmailBridge").set_defaults(handler=_cmd_accounts)

    p_stats = sub.add_parser("stats", parents=[common], help="Inspect sync progress, remote Gmail totals, and local SQLite size")
    p_stats.add_argument("--refresh", action="store_true", help="Fetch fresh messagesTotal/threadsTotal from Gmail profile first")
    p_stats.set_defaults(handler=_cmd_stats)

    p_sync = sub.add_parser("sync", parents=[common], help="Trigger on-demand account sync")
    p_sync.add_argument("--account", default="all", help="Account UUID or 'all' (default: all)")
    p_sync.set_defaults(handler=_cmd_sync)

    p_search = sub.add_parser("search", parents=[common], help="Search or filter threads via FTS5/trigram, priority, proposed action, or note prefix")
    p_search.add_argument("--query", default=None, help="Optional FTS5/trigram search query string")
    p_search.add_argument("--account", default=None, help="Account UUID or 'all'")
    p_search.add_argument("--label", default=None, help="Filter by label ID (e.g. UNREAD, INBOX)")
    p_search.add_argument("--priority", choices=["P0", "P1", "P2", "P3"], default=None, help="Filter by AI priority")
    p_search.add_argument("--proposed", choices=["none", "archive", "trash"], default=None, help="Filter by proposed triage action")
    p_search.add_argument("--note-prefix", default=None, help="Filter by ai_triage_note prefix")
    p_search.add_argument("--since", type=int, default=None, help="Minimum epoch timestamp (seconds)")
    p_search.add_argument("--cursor", default=None, help="Composite cursor (<last_ts:thread_pk>)")
    p_search.add_argument("--limit", type=int, default=20, help="Page size (default: 20)")
    p_search.set_defaults(handler=_cmd_search)

    p_triage = sub.add_parser("triage", parents=[common], help="Fetch clean latest_text batch for triage")
    p_triage.add_argument("--account", default=None, help="Account UUID or 'all'")
    p_triage.add_argument("--cursor", default=None, help="Composite cursor (<last_ts:thread_pk>)")
    p_triage.add_argument("--limit", type=int, default=3, help="Batch size (default: 3, max: 3)")
    p_triage.set_defaults(handler=_cmd_triage)

    p_ai_triage = sub.add_parser("ai-triage", parents=[common], help="Record AI priority and proposed action")
    p_ai_triage.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_ai_triage.add_argument("--priority", required=True, choices=["P0", "P1", "P2", "P3"], help="AI priority")
    p_ai_triage.add_argument("--proposed", required=True, choices=["none", "archive", "trash"], help="Proposed triage action")
    p_ai_triage.add_argument("--note", default=None, help="Optional triage note")
    p_ai_triage.set_defaults(handler=_cmd_ai_triage)

    p_label = sub.add_parser("label", parents=[common], help="Add or remove a user label on a thread")
    p_label.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_label.add_argument("--op", required=True, choices=["add_label", "remove_label"], help="Label operation kind")
    p_label.add_argument("--label-id", required=True, help="User Gmail label ID")
    p_label.set_defaults(handler=_cmd_label)

    p_draft = sub.add_parser("draft-create", parents=[common], help="Create a pending_ceo email draft")
    p_draft.add_argument("--account", required=True, help="Account UUID")
    p_draft.add_argument("--thread", type=int, default=None, help="Optional thread_pk for reply")
    p_draft.add_argument("--subject", required=True, help="Draft subject")
    p_draft.add_argument("--to", action="append", default=[], help="Recipient email (auto-selected if omitted)")
    p_draft.add_argument("--cc", action="append", default=[], help="CC email (repeatable or comma-separated)")
    p_draft.add_argument("--body-file", required=True, help="Path to UTF-8 plain text body file")
    p_draft.set_defaults(handler=_cmd_draft_create)

    p_digest = sub.add_parser("sec-digest", parents=[common], help="Fetch compact security/ops digest")
    p_digest.add_argument("--max-lines", type=int, default=30, help="Max digest lines (default: 30, max: 30)")
    p_digest.set_defaults(handler=_cmd_sec_digest)

    return parser


def _format_output(command: str, data: Any, as_json: bool, max_lines: int = MAX_DIGEST_LINES) -> str:
    if as_json or (isinstance(data, dict) and data.get("dry_run") is True):
        return json.dumps(data, ensure_ascii=False, indent=2)
    if command == "stats" and isinstance(data, dict):
        totals = data.get("totals", {})
        storage = data.get("storage", {})
        accounts = data.get("accounts", [])
        lines = []
        for a in accounts:
            sm = int(a.get("synced_messages_count", 0))
            rm = a.get("remote_messages_total")
            st = int(a.get("synced_threads_count", 0))
            rt = a.get("remote_threads_total")
            unr = int(a.get("unread_threads_count", 0))
            cp_tag = " [đang tải tiếp]" if a.get("has_reconcile_checkpoint") else ""
            rm_str = f"/{rm}" if rm is not None else ""
            rt_str = f"/{rt}" if rt is not None else ""
            lines.append(
                f"{a.get('email')} | {a.get('sync_status')}{cp_tag} | "
                f"thư: {sm}{rm_str} ({_fmt_pct(sm, rm)}) | "
                f"luồng: {st}{rt_str} ({unr} chưa đọc) | "
                f"Gmail gốc: {_fmt_bytes(a.get('synced_raw_size_bytes'))} | "
                f"Text: {_fmt_bytes(a.get('synced_text_size_bytes'))}"
            )
        t_sm = int(totals.get("synced_messages_count", 0))
        t_rm = totals.get("remote_messages_total")
        known = int(totals.get("remote_accounts_known", 0))
        if accounts and known == len(accounts) and t_rm is not None:
            t_progress = f"{t_sm}/{t_rm} ({_fmt_pct(t_sm, t_rm)})"
        elif known > 0:
            t_progress = f"{t_sm} ({known}/{len(accounts)} hòm có tổng Gmail)"
        else:
            t_progress = str(t_sm)
        lines.append(
            f"TỔNG HỆ THỐNG | thư: {t_progress} | "
            f"luồng: {totals.get('synced_threads_count', 0)} ({totals.get('unread_threads_count', 0)} chưa đọc) | "
            f"Gmail gốc: {_fmt_bytes(totals.get('synced_raw_size_bytes'))} | "
            f"Text: {_fmt_bytes(totals.get('synced_text_size_bytes'))}"
        )
        lines.append(
            f"PHÂN LOẠI | Tri thức: {totals.get('knowledge_labeled_threads', 0)} luồng | "
            f"Rác đề xuất: {totals.get('trash_proposed_threads', 0)} luồng "
            f"({_fmt_bytes(totals.get('trash_proposed_raw_size_bytes'))} Gmail gốc)"
        )
        lines.append(
            f"KHO ĐĨA (SQLite) | db: {_fmt_bytes(storage.get('db_file_bytes'))} | "
            f"wal: {_fmt_bytes(storage.get('wal_file_bytes'))} | "
            f"tổng đĩa: {_fmt_bytes(storage.get('total_sqlite_bytes'))} | "
            f"pages: {_fmt_bytes(storage.get('sqlite_logical_bytes'))}"
        )
        return "\n".join(lines)
    if command == "accounts" and isinstance(data, list):
        lines = []
        for a in data:
            sm = int(a.get("synced_messages_count", 0))
            rm = a.get("remote_messages_total")
            rm_str = f"/{rm} ({_fmt_pct(sm, rm)})" if rm is not None else ""
            lines.append(
                f"{a.get('email')} ({a.get('account_id')}) | {a.get('sync_status')} | "
                f"thư: {sm}{rm_str} | luồng: {a.get('synced_threads_count', 0)} | "
                f"Gmail gốc: {_fmt_bytes(a.get('synced_raw_size_bytes'))}"
            )
        return "\n".join(lines) if lines else "(chưa kết nối tài khoản nào)"
    if command == "search" and isinstance(data, dict):
        items = data.get("items", [])
        lines = [
            f"Hiển thị {len(items)} / ~{data.get('total_approx', 0)} luồng | "
            f"Dung lượng nhóm: {_fmt_bytes(data.get('total_size_bytes'))}"
        ]
        for t in items:
            prio = t.get("ai_priority") or "-"
            lines.append(
                f"#{t.get('thread_pk')} [{t.get('email')}] [{prio}/{t.get('proposed_action')}] "
                f"[{_fmt_bytes(t.get('total_size_bytes'))}] {t.get('subject')}"
            )
        if data.get("next_cursor"):
            lines.append(f"next_cursor={data['next_cursor']}")
        return "\n".join(lines)
    if command == "sec-digest" and isinstance(data, dict):
        lines = list(data.get("lines", []))
        alerts = list(data.get("reauth_alerts", []))
        out = lines[:]
        for alert in alerts:
            out.append(f"[REAUTH] {alert}")
        return "\n".join(out[:max_lines])
    return json.dumps(data, ensure_ascii=False, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    start_ns = time.monotonic_ns()
    token: str | None = None
    transport: tuple[str, str] | None = None
    detected_office = _detect_workspace_office()
    telemetry_office: Path | None = detected_office
    guard_path: Path | None = None
    exit_code = 1
    error_code: str | None = None
    dry_run = False
    command_name = "__parse_error__"
    telemetry_disabled = os.environ.get(ENV_TELEMETRY_DISABLED_KEY, "0") == "1"

    try:
        args = parser.parse_args(argv)
        command_name = str(getattr(args, "command", "unknown"))
        dry_run = bool(getattr(args, "dry_run", False))
        telemetry_disabled = bool(telemetry_disabled or getattr(args, "no_telemetry", False))
        telemetry_office = _resolve_telemetry_office(args, detected_office)

        mcp_env = _load_mcp_env()
        state_dir = _resolve_state_dir(detected_office)
        guard_path = state_dir / "retry_guard.json"
        _handle_retry_guard_reset(args, guard_path, command_name, dry_run=dry_run)
        _check_retry_circuit_breaker(guard_path, command_name)

        token = _require_token(mcp_env)
        transport = _resolve_transport(args, mcp_env)
        result = args.handler(args, transport, token, state_dir)

        _record_retry_outcome(guard_path, command_name, None, dry_run=dry_run)

        as_json = bool(getattr(args, "json", False))
        digest_cap = int(getattr(args, "max_lines", MAX_DIGEST_LINES))
        sys.stdout.write(_redact_str(_format_output(command_name, result, as_json, digest_cap), token) + "\n")
        exit_code = 0
        return 0
    except SystemExit as exc:
        if exc.code in (None, 0):
            telemetry_disabled = True
            exit_code = 0
        else:
            exit_code = int(exc.code) if isinstance(exc.code, int) else 1
        raise
    except CliError as err:
        error_code = err.code
        if guard_path is not None:
            _record_retry_outcome(guard_path, command_name, err.code, dry_run=dry_run)
        exit_code = _emit_error(err, secret=token)
        return exit_code
    except Exception as exc:  # pragma: no cover - defensive fallback
        error_code = "unexpected_error"
        if guard_path is not None:
            _record_retry_outcome(guard_path, command_name, error_code, dry_run=dry_run)
        exit_code = _emit_error(CliError("unexpected_error", str(exc)), secret=token)
        return exit_code
    finally:
        duration_ms = int((time.monotonic_ns() - start_ns) / 1_000_000)
        _append_telemetry(
            telemetry_office,
            disabled=telemetry_disabled,
            command=command_name,
            transport_kind=transport[0] if transport else None,
            exit_code=exit_code,
            duration_ms=duration_ms,
            dry_run=dry_run,
            error_code=error_code,
        )


if __name__ == "__main__":
    raise SystemExit(main())
