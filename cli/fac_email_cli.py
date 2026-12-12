#!/usr/bin/env python3
"""EmailBridge v4.3.0 Agent-First zero-token AI CLI over HTTPS Tailscale or Unix socket."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import mimetypes
import os
import re
import socket
import stat
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_SOCKET_PATH = "/run/emailbridge/http.sock"
ENV_SOCKET_KEY = "EMAILBRIDGE_SOCKET"
ENV_URL_KEY = "EMAILBRIDGE_URL"
ENV_TOKEN_KEY = "AI_AGENT_TOKEN"
ENV_INTERACTIVE_TOKEN_KEY = "AI_INTERACTIVE_TOKEN"
ENV_BACKGROUND_TOKEN_KEY = "AI_BACKGROUND_TOKEN"
ENV_STATE_DIR_KEY = "EMAILBRIDGE_STATE_DIR"
ENV_TELEMETRY_DISABLED_KEY = "EMAILBRIDGE_TELEMETRY_DISABLED"
ENV_OFFICE_AUTODETECT_KEY = "EMAILBRIDGE_OFFICE_AUTODETECT"
ENV_OUTPUT_KEY = "EMAILBRIDGE_OUTPUT"
DEFAULT_TIMEOUT_SECS = 30.0
MAX_FIX_ROUNDS = 3
MAX_TRIAGE_LIMIT = 3
MAX_BATCH_TRIAGE_ITEMS = 50
MAX_DRAFT_ATTACHMENTS = 5
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_DIGEST_LINES = 30
MAX_DEDUP_HISTORY = 50

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MCP_ALLOWED_KEYS = frozenset({
    ENV_TOKEN_KEY,
    ENV_INTERACTIVE_TOKEN_KEY,
    ENV_BACKGROUND_TOKEN_KEY,
    ENV_URL_KEY,
    ENV_SOCKET_KEY,
})
BREAKER_TRANSPORT_CODES = frozenset({"network_error", "socket_error", "http_protocol_error"})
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


def _redact_str(text: str, secret: str | tuple[str, ...] | list[str] | None = None) -> str:
    masked = BEARER_RE.sub(r"\1[REDACTED]", text)
    if isinstance(secret, (list, tuple)):
        for item in secret:
            if item:
                masked = masked.replace(item, "[REDACTED]")
    elif secret:
        masked = masked.replace(secret, "[REDACTED]")
    return masked


def _redact_obj(value: Any, secret: str | tuple[str, ...] | list[str] | None = None) -> Any:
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


def _emit_error(err: CliError, secret: str | tuple[str, ...] | list[str] | None = None) -> int:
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


def _collect_loaded_secrets(mcp_env: dict[str, str], chosen: str | None = None) -> list[str]:
    vals: list[str] = []
    for key in (ENV_INTERACTIVE_TOKEN_KEY, ENV_BACKGROUND_TOKEN_KEY, ENV_TOKEN_KEY):
        val = _env_or_mcp(key, mcp_env)
        if val and val not in vals:
            vals.append(val)
    if chosen and chosen not in vals:
        vals.append(chosen)
    return vals


def _require_token(mcp_env: dict[str, str], role: str = "auto") -> str:
    role_norm = (role or "auto").strip().lower()
    if role_norm == "interactive":
        token = _env_or_mcp(ENV_INTERACTIVE_TOKEN_KEY, mcp_env)
        if not token:
            raise CliError(
                "missing_token",
                f"Environment variable {ENV_INTERACTIVE_TOKEN_KEY} is required when --token-role=interactive",
                error_hint=_build_hint(
                    f"Thiếu khóa tương tác {ENV_INTERACTIVE_TOKEN_KEY}",
                    "Chế độ --token-role interactive không cho phép dùng fallback background token.",
                    f"Chạy rotate-ai-tokens --role interactive trên Acer và lưu {ENV_INTERACTIVE_TOKEN_KEY} vào ~/.gemini/config/.mcp.env.",
                ),
            )
        return token
    if role_norm == "background":
        token = _env_or_mcp(ENV_BACKGROUND_TOKEN_KEY, mcp_env) or _env_or_mcp(ENV_TOKEN_KEY, mcp_env)
        if not token:
            raise CliError(
                "missing_token",
                f"Environment variable {ENV_BACKGROUND_TOKEN_KEY} or {ENV_TOKEN_KEY} is required for --token-role=background",
                error_hint=_build_hint(
                    f"Thiếu khóa nền {ENV_BACKGROUND_TOKEN_KEY} / {ENV_TOKEN_KEY}",
                    "Biến môi trường và ~/.gemini/config/.mcp.env đều chưa có background token.",
                    f"Lưu {ENV_BACKGROUND_TOKEN_KEY} hoặc {ENV_TOKEN_KEY} vào ~/.gemini/config/.mcp.env.",
                ),
            )
        return token
    token = (
        _env_or_mcp(ENV_INTERACTIVE_TOKEN_KEY, mcp_env)
        or _env_or_mcp(ENV_TOKEN_KEY, mcp_env)
        or _env_or_mcp(ENV_BACKGROUND_TOKEN_KEY, mcp_env)
    )
    if not token:
        raise CliError(
            "missing_token",
            f"One of {ENV_INTERACTIVE_TOKEN_KEY}, {ENV_TOKEN_KEY}, or {ENV_BACKGROUND_TOKEN_KEY} is required (env or ~/.gemini/config/.mcp.env)",
            error_hint=_build_hint(
                f"Thiếu khóa xác thực {ENV_TOKEN_KEY}",
                "Biến môi trường và tệp ~/.gemini/config/.mcp.env đều chưa có token.",
                f"Lưu {ENV_INTERACTIVE_TOKEN_KEY} / {ENV_BACKGROUND_TOKEN_KEY} vào ~/.gemini/config/.mcp.env trên máy trạm (không ghi vào repo).",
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
            "EmailBridge khóa cứng thao tác này cho CEO (xóa, gửi thư, nhãn hệ thống, OAuth, sửa nháp CEO).",
            "Tạo đề xuất/nháp mới hoặc nhờ CEO duyệt trực tiếp trên Web UI.",
        ),
        404: _build_hint(
            "Không tìm thấy tài nguyên trên EmailBridge (404)",
            "ID luồng, tệp đính kèm, bản nháp hoặc đường dẫn Gmail chưa tồn tại trong kho cục bộ.",
            "Dùng search / thread-read / draft-list để kiểm tra đúng ID trước khi gọi lại.",
        ),
        409: _build_hint(
            "Xung đột trạng thái hoặc trùng khóa thao tác (409)",
            "Dữ liệu hoặc idempotency_key đã được xử lý hoặc bản nháp đã bị xóa trên Gmail.",
            "Tải lại danh sách mới bằng search / triage / draft-list trước khi quyết định tiếp.",
        ),
        422: _build_hint(
            "Dữ liệu đầu vào hoặc cấu hình chưa hợp lệ (422)",
            "Tham số sai định dạng, Markdown chứa thẻ XSS bị cấm, có trường Bcc bị cấm, hoặc thiếu người nhận.",
            "Kiểm tra lại tham số/nội dung lệnh theo schema rồi thử lại.",
        ),
        423: _build_hint(
            "Hệ thống đang khóa KILL_SWITCH (423)",
            "EmailBridge đang ở chế độ read_only hoặc full_freeze.",
            "Dừng thao tác bị chặn và báo cáo lên /sec để CEO mở khóa.",
        ),
        429: _build_hint(
            "Chạm giới hạn tốc độ theo giờ (429)",
            "Hệ thống tạm chặn để tránh quá tải hàng đợi hoặc băng thông Gmail.",
            "Chờ sang chu kỳ sau hoặc báo CEO duyệt bớt nháp trên Web UI.",
        ),
    }
    return hints.get(status)


def _request_raw(
    transport: tuple[str, str],
    token: str,
    method: str,
    path: str,
    *,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    accept: str = "application/json",
) -> tuple[int, dict[str, str], bytes]:
    req_headers: dict[str, str] = {"Authorization": f"Bearer {token}", "Accept": accept}
    if headers:
        req_headers.update(headers)

    conn, base_path = _open_connection(transport)
    full_path = f"{base_path}{path}" if base_path else path
    try:
        conn.request(method, full_path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        resp_bytes = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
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

    if resp.status >= 400:
        resp_text = resp_bytes.decode("utf-8", errors="replace").strip()
        parsed: Any = resp_text
        if resp_text:
            try:
                parsed = json.loads(resp_text)
            except json.JSONDecodeError:
                parsed = resp_text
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

    return resp.status, resp_headers, resp_bytes


def _request_json(
    transport: tuple[str, str],
    token: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    headers: dict[str, str] = {}
    if extra_headers:
        headers.update(extra_headers)
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    _, _, resp_bytes = _request_raw(
        transport, token, method, path, raw_body=raw_body, headers=headers, accept="application/json"
    )
    resp_text = resp_bytes.decode("utf-8", errors="replace").strip()
    if not resp_text:
        return {}
    try:
        return json.loads(resp_text)
    except json.JSONDecodeError:
        return resp_text


def _request_multipart(
    transport: tuple[str, str],
    token: str,
    path: str,
    fields: dict[str, str],
    file_field: str,
    filename: str,
    content_type: str,
    file_bytes: bytes,
) -> Any:
    boundary = f"----EmailBridgeCli{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    safe_fname = filename.replace('"', "").replace("\r", "").replace("\n", "") or "attachment.bin"
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_fname}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    raw_body = b"".join(chunks)

    _, _, resp_bytes = _request_raw(
        transport,
        token,
        "POST",
        path,
        raw_body=raw_body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        accept="application/json",
    )
    resp_text = resp_bytes.decode("utf-8", errors="replace").strip()
    return json.loads(resp_text) if resp_text else {}


def _detect_workspace_office() -> Path | None:
    if os.environ.get(ENV_OFFICE_AUTODETECT_KEY, "1") == "0":
        return None
    cur = Path(__file__).resolve().parent
    for _ in range(6):
        candidate = cur / "01_OPERATION" / "Agent_Offices" / "A_root_EmailCommander"
        if candidate.is_dir():
            return candidate
        if cur.parent == cur:
            break
        cur = cur.parent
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
                f"Ngắt mạch bảo vệ lệnh '{command}' sau {streak} lần lỗi hạ tầng liên tiếp",
                f"Lệnh '{command}' thất bại liên tiếp ({last_err}).",
                "Dừng thử lại tự động, kiểm tra máy chủ/mạng và mở bằng --reset-retry-guard --approval-ref <mã>.",
            ),
        )


def _should_trip_breaker(err: CliError | None, error_code: str | None) -> bool:
    """Only count transport/protocol failures and HTTP 5xx toward MAX_FIX_ROUNDS."""
    if error_code is None:
        return False
    if error_code in BREAKER_TRANSPORT_CODES:
        return True
    if err is not None and err.status is not None and err.status >= 500:
        return True
    return False


def _record_retry_outcome(
    guard_path: Path,
    command: str,
    err: CliError | None,
    error_code: str | None,
    *,
    dry_run: bool = False,
) -> None:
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
    if not _should_trip_breaker(err, error_code):
        return
    prev = cmds.get(command, {}) if isinstance(cmds.get(command), dict) else {}
    streak = int(prev.get("consecutive_failures") or 0) + 1
    label = f"http_{err.status}" if err is not None and err.status is not None else error_code
    cmds[command] = {
        "consecutive_failures": streak,
        "last_error_code": _redact_str(label),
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
        "sec_notification": "Đề xuất đẩy cảnh báo lên /sec (A-02) Notifications",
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


def _sanitize_download_filename(raw_name: str, attachment_id: int) -> str:
    base = Path(raw_name.replace("\\", "/")).name
    cleaned = re.sub(r"[\x00-\x1f<>:\"/\\|?*]+", "_", base).strip(" .")
    if not cleaned or cleaned in {".", ".."}:
        return f"attachment_{attachment_id}.bin"
    return cleaned


def _cmd_capabilities(_args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    return _request_json(transport, token, "GET", "/api/v1/ops/capabilities")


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
    needs_triage = bool(getattr(args, "needs_triage", False))
    filter_values = (
        args.query,
        args.account,
        getattr(args, "label", None),
        getattr(args, "priority", None),
        getattr(args, "proposed", None),
        getattr(args, "note_prefix", None),
        args.since,
        getattr(args, "category", None),
        getattr(args, "domain", None),
        getattr(args, "review_status", None),
        getattr(args, "due_before", None),
    )
    if all(v is None for v in filter_values) and not needs_triage:
        raise CliError(
            "invalid_arguments",
            "search requires at least one filter (--query, --account, --label, --priority, --proposed, --note-prefix, --since, --needs-triage, --category, --domain, --review-status, or --due-before)",
            error_hint=_build_hint(
                "Thiếu điều kiện tìm kiếm/lọc",
                "Lệnh search yêu cầu ít nhất 1 bộ lọc để tránh quét toàn kho vô ích.",
                "Truyền --query, --needs-triage, --category, --domain, --proposed, --priority, --label hoặc --account.",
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
    if needs_triage:
        params["needs_triage"] = "true"
    if getattr(args, "category", None) is not None:
        params["triage_category"] = args.category
    if getattr(args, "domain", None) is not None:
        params["sender_domain"] = args.domain
    if getattr(args, "review_status", None) is not None:
        params["ceo_review_status"] = args.review_status
    if getattr(args, "due_before", None) is not None:
        params["due_before"] = str(args.due_before)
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
    if getattr(args, "needs_triage", False):
        params["needs_triage"] = "true"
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


def _cmd_thread_read(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    return _request_json(transport, token, "GET", f"/api/v1/threads/{args.thread}")


def _cmd_resolve_url(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    if not str(args.url).strip():
        raise CliError("validation_error", "--url must not be empty")
    params: dict[str, str] = {"url": args.url.strip()}
    if getattr(args, "account", None):
        params["account_id"] = args.account
    qs = urllib.parse.urlencode(params)
    return _request_json(transport, token, "GET", f"/api/v1/threads/by-gmail-url?{qs}")


def _cmd_attachment_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    detail = _request_json(transport, token, "GET", f"/api/v1/threads/{args.thread}")
    atts = detail.get("attachments", []) if isinstance(detail, dict) else []
    return {"thread_pk": args.thread, "count": len(atts), "attachments": atts}


def _cmd_attachment_get(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    out_file = getattr(args, "out", None)
    out_dir = getattr(args, "out_dir", None)
    force = bool(getattr(args, "force", False))
    if not out_file and not out_dir:
        raise CliError(
            "invalid_arguments",
            "attachment-get requires --out-dir <dir> or --out <path>",
            error_hint=_build_hint(
                "Thiếu thư mục hoặc đường dẫn lưu tệp đính kèm",
                "Phải chỉ định nơi lưu rõ ràng để tránh ghi đè ngoài ý muốn.",
                "Truyền --out-dir <thư_mục> hoặc --out <tệp_đích>.",
            ),
        )

    if out_file:
        raw_out = Path(str(out_file))
        if ".." in raw_out.parts:
            raise CliError("unsafe_path", "Refusing parent traversal ('..') in --out path")
        if raw_out.is_symlink():
            raise CliError("unsafe_path", f"Destination must not be a symlink: {raw_out}")
        if raw_out.exists() and not force:
            raise CliError(
                "file_exists",
                f"Destination file already exists: {raw_out} (pass --force to overwrite)",
                error_hint=_build_hint(
                    "Tệp đích đã tồn tại",
                    f"Chặn ghi đè '{raw_out}'.",
                    "Chọn tên tệp khác hoặc truyền --force nếu chắc chắn muốn ghi đè.",
                ),
            )

    if out_dir:
        base_dir_raw = Path(str(out_dir))
        if base_dir_raw.is_symlink():
            raise CliError("unsafe_path", f"--out-dir must not be a symlink: {base_dir_raw}")
        base_dir_raw.mkdir(parents=True, exist_ok=True)
        base_dir = base_dir_raw.resolve()
    else:
        base_dir = None

    _, resp_headers, raw_bytes = _request_raw(
        transport,
        token,
        "GET",
        f"/api/v1/attachments/{args.attachment}/download",
        accept="*/*",
    )
    disp = resp_headers.get("content-disposition", "")
    fname_match = re.search(r'filename="?([^";\r\n]+)"?', disp, re.IGNORECASE)
    server_fname = fname_match.group(1) if fname_match else f"attachment_{args.attachment}.bin"
    safe_name = _sanitize_download_filename(server_fname, args.attachment)

    if base_dir is not None:
        dest = (base_dir / safe_name).resolve()
        try:
            dest.relative_to(base_dir)
        except ValueError as exc:
            raise CliError("unsafe_path", f"Resolved path escapes --out-dir: {dest}") from exc
        if dest.is_symlink():
            raise CliError("unsafe_path", f"Destination must not be a symlink: {dest}")
        if dest.exists() and not force:
            raise CliError(
                "file_exists",
                f"Destination file already exists: {dest} (pass --force to overwrite)",
            )
    else:
        dest_raw = Path(str(out_file))
        dest_raw.parent.mkdir(parents=True, exist_ok=True)
        dest = dest_raw.resolve()

    dest.write_bytes(raw_bytes)
    return {
        "attachment_id": args.attachment,
        "filename": safe_name,
        "saved_path": str(dest),
        "size_bytes": len(raw_bytes),
        "content_type": resp_headers.get("content-type", "application/octet-stream"),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "untrusted_content": True,
    }


def _cmd_sender_stats(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    params: dict[str, str] = {"limit": str(args.limit)}
    if getattr(args, "account", None):
        params["account_id"] = args.account
    if getattr(args, "domain", None):
        params["domain"] = args.domain
    qs = urllib.parse.urlencode(params)
    return _request_json(transport, token, "GET", f"/api/v1/ops/senders/top?{qs}")


def _cmd_sender_profile_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    params: dict[str, str] = {}
    if getattr(args, "account", None):
        params["account_id"] = args.account
    qs = urllib.parse.urlencode(params)
    suffix = f"?{qs}" if qs else ""
    return _request_json(transport, token, "GET", f"/api/v1/senders/profiles{suffix}")


def _cmd_sender_profile_set(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    payload: dict[str, Any] = {
        "account_id": args.account,
        "match_kind": args.match_kind,
        "match_value": args.match_value.strip(),
        "classification": args.classification,
        "default_priority": getattr(args, "default_priority", None),
        "default_proposed_action": getattr(args, "default_proposed", None),
        "notes": args.notes or "",
    }
    if not payload["match_value"]:
        raise CliError("validation_error", "--match-value must not be empty")
    if getattr(args, "dry_run", False):
        return {
            "dry_run": True,
            "command": "sender-profile-set",
            "method": "PUT",
            "path": "/api/v1/senders/profiles",
            "body": payload,
        }
    return _request_json(transport, token, "PUT", "/api/v1/senders/profiles", body=payload)


def _cmd_ai_triage(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    payload: dict[str, Any] = {
        "ai_priority": args.priority,
        "proposed_action": args.proposed,
        "ai_triage_note": args.note,
    }
    if getattr(args, "category", None) is not None:
        payload["triage_category"] = args.category
    if getattr(args, "summary", None) is not None:
        payload["ai_summary"] = args.summary
    if getattr(args, "rationale", None) is not None:
        payload["ai_rationale"] = args.rationale
    if getattr(args, "confidence", None) is not None:
        payload["ai_confidence"] = args.confidence
    if getattr(args, "due_at", None) is not None:
        payload["action_due_at"] = args.due_at
    path = f"/api/v1/threads/{args.thread}/ai-note"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "ai-triage", "method": "PATCH", "path": path, "body": payload}
    return _request_json(transport, token, "PATCH", path, body=payload)


def _cmd_ai_triage_batch(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    try:
        raw_text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except OSError as exc:
        raise CliError("io_error", f"Failed to read batch file '{args.file}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CliError("validation_error", f"Invalid JSON in '{args.file}': {exc}") from exc

    if isinstance(parsed, dict) and isinstance(parsed.get("items"), list):
        items = parsed["items"]
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise CliError("validation_error", "ai-triage-batch JSON must be a list or an object with an 'items' array")

    if not items or len(items) > MAX_BATCH_TRIAGE_ITEMS:
        raise CliError(
            "validation_error",
            f"ai-triage-batch requires 1..{MAX_BATCH_TRIAGE_ITEMS} items (got {len(items)})",
        )
    payload = {"items": items}
    path = "/api/v1/threads/ai-triage-batch"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "ai-triage-batch", "method": "POST", "path": path, "body": payload}
    return _request_json(transport, token, "POST", path, body=payload)


def _cmd_label_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    acc = urllib.parse.quote(args.account, safe="")
    return _request_json(transport, token, "GET", f"/api/v1/accounts/{acc}/labels")


def _cmd_label_create(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    name = args.name.strip()
    if not name:
        raise CliError("validation_error", "--name must not be empty")
    acc = urllib.parse.quote(args.account, safe="")
    path = f"/api/v1/accounts/{acc}/labels"
    payload = {"name": name}
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "label-create", "method": "POST", "path": path, "body": payload}
    return _request_json(transport, token, "POST", path, body=payload)


def _cmd_label_rename(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    name = args.name.strip()
    if not name:
        raise CliError("validation_error", "--name must not be empty")
    acc = urllib.parse.quote(args.account, safe="")
    lbl = urllib.parse.quote(args.label_id, safe="")
    path = f"/api/v1/accounts/{acc}/labels/{lbl}"
    payload = {"name": name}
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "label-rename", "method": "PATCH", "path": path, "body": payload}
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


def _cmd_draft_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    params: dict[str, str] = {}
    if getattr(args, "status", None):
        params["status"] = args.status
    qs = urllib.parse.urlencode(params)
    suffix = f"?{qs}" if qs else ""
    return _request_json(transport, token, "GET", f"/api/v1/drafts{suffix}")


def _cmd_draft_get(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    did = urllib.parse.quote(args.approval_id, safe="")
    return _request_json(transport, token, "GET", f"/api/v1/drafts/{did}")


def _cmd_draft_attach(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    file_path = Path(args.file)
    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        raise CliError("io_error", f"Failed to read attachment '{args.file}': {exc}") from exc
    if len(raw_bytes) > MAX_ATTACHMENT_BYTES:
        raise CliError(
            "validation_error",
            f"Attachment '{file_path.name}' ({len(raw_bytes)} bytes) exceeds {MAX_ATTACHMENT_BYTES} bytes limit",
        )
    guessed_type, _ = mimetypes.guess_type(file_path.name)
    content_type = guessed_type or "application/octet-stream"
    if getattr(args, "dry_run", False):
        return {
            "dry_run": True,
            "command": "draft-attach",
            "method": "POST",
            "path": "/api/v1/drafts/attachments",
            "account_id": args.account,
            "filename": file_path.name,
            "mime_type": content_type,
            "size_bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
    return _request_multipart(
        transport,
        token,
        "/api/v1/drafts/attachments",
        {"account_id": args.account},
        "file",
        file_path.name,
        content_type,
        raw_bytes,
    )


def _draft_fingerprint(
    account_id: str,
    thread_pk: int | None,
    subject: str,
    to_addrs: list[str],
    cc_addrs: list[str],
    body_text: str,
    body_format: str = "plain",
    draft_kind: str = "new_or_reply",
    source_message_pk: int | None = None,
    attachment_upload_ids: list[str] | None = None,
    forward_attachment_ids: list[int] | None = None,
) -> str:
    canonical = json.dumps(
        [
            account_id,
            thread_pk,
            subject,
            sorted(to_addrs),
            sorted(cc_addrs),
            body_text,
            body_format,
            draft_kind,
            source_message_pk,
            sorted(attachment_upload_ids or []),
            sorted(forward_attachment_ids or []),
        ],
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
    attach_ids = [x.strip() for x in (getattr(args, "attach", None) or []) if str(x).strip()]
    fwd_att_ids = list(getattr(args, "forward_attachment", None) or [])
    if len(attach_ids) + len(fwd_att_ids) > MAX_DRAFT_ATTACHMENTS:
        raise CliError(
            "validation_error",
            f"Total attachments ({len(attach_ids) + len(fwd_att_ids)}) exceeds cap ({MAX_DRAFT_ATTACHMENTS})",
        )
    draft_kind = str(getattr(args, "draft_kind", "new_or_reply"))
    body_format = str(getattr(args, "format", "plain"))
    source_msg = getattr(args, "source_message", None)
    dry_run = bool(getattr(args, "dry_run", False))

    if not to_addrs and draft_kind == "new_or_reply":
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
    elif not to_addrs and draft_kind == "forward":
        raise CliError("validation_error", "Forward draft requires explicit --to recipient(s)")

    payload: dict[str, Any] = {
        "account_id": args.account,
        "thread_pk": args.thread,
        "subject": args.subject,
        "to_addrs": to_addrs,
        "cc_addrs": cc_addrs if cc_addrs else None,
        "body_text": body_text,
        "body_format": body_format,
        "attachment_upload_ids": attach_ids,
        "draft_kind": draft_kind,
        "source_message_pk": source_msg,
        "forward_attachment_ids": fwd_att_ids,
    }
    if dry_run:
        return {"dry_run": True, "command": "draft-create", "method": "POST", "path": "/api/v1/drafts", "body": payload}

    dedup_path = state_dir / "draft_dedup.json"
    fingerprint = _draft_fingerprint(
        args.account,
        args.thread,
        args.subject,
        to_addrs,
        cc_addrs,
        body_text,
        body_format,
        draft_kind,
        source_msg,
        attach_ids,
        fwd_att_ids,
    )
    dedup_state = _read_json_file(dedup_path, {})
    recent = [str(x) for x in dedup_state.get("recent_fingerprints", []) if x]
    if dedup_state.get("last_fingerprint") and dedup_state["last_fingerprint"] not in recent:
        recent.append(str(dedup_state["last_fingerprint"]))
    if fingerprint in recent:
        raise CliError(
            "duplicate_draft_blocked",
            "Blocked duplicate draft-create with identical canonical draft parameters",
            error_hint=_build_hint(
                "Chặn tạo trùng bản nháp đã tồn tại gần đây",
                "Cùng nội dung, định dạng, đính kèm, người nhận và luồng đã được gửi tạo nháp trước đó.",
                "Kiểm tra danh sách draft-list trên CLI hoặc Web UI trước khi tạo mới.",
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


def _cmd_draft_update(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    payload: dict[str, Any] = {}
    if getattr(args, "subject", None) is not None:
        payload["subject"] = args.subject
    if getattr(args, "to", None) is not None:
        payload["to_addrs"] = _parse_addr_list(args.to)
    if getattr(args, "cc", None) is not None:
        payload["cc_addrs"] = _parse_addr_list(args.cc)
    if getattr(args, "body_file", None) is not None:
        try:
            payload["body_text"] = Path(args.body_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise CliError("io_error", f"Failed to read --body-file '{args.body_file}': {exc}") from exc
    if getattr(args, "format", None) is not None:
        payload["body_format"] = args.format
    if getattr(args, "clear_attachments", False):
        payload["attachment_upload_ids"] = []
    elif getattr(args, "attach", None) is not None:
        att_list = [x.strip() for x in args.attach if str(x).strip()]
        if len(att_list) > MAX_DRAFT_ATTACHMENTS:
            raise CliError("validation_error", f"Attachments exceed cap ({MAX_DRAFT_ATTACHMENTS})")
        payload["attachment_upload_ids"] = att_list

    if not payload:
        raise CliError(
            "invalid_arguments",
            "draft-update requires at least one field (--subject, --to, --cc, --body-file, --format, --attach, --clear-attachments)",
        )
    did = urllib.parse.quote(args.approval_id, safe="")
    path = f"/api/v1/drafts/{did}"
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "draft-update", "method": "PATCH", "path": path, "body": payload}
    return _request_json(transport, token, "PATCH", path, body=payload)


def _cmd_draft_dismiss(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    did = urllib.parse.quote(args.approval_id, safe="")
    path = f"/api/v1/drafts/{did}/dismiss"
    payload: dict[str, Any] = {}
    if getattr(args, "note", None) is not None:
        payload["ceo_feedback_note"] = args.note
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "draft-dismiss", "method": "POST", "path": path, "body": payload}
    return _request_json(transport, token, "POST", path, body=payload)


def _cmd_policy_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    params: dict[str, str] = {}
    if getattr(args, "account", None):
        params["account_id"] = args.account
    qs = f"?{urllib.parse.urlencode(params)}" if params else ""
    return _request_json(transport, token, "GET", f"/api/v1/ops/send-policies/active{qs}")


def _cmd_policy_check(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    did = urllib.parse.quote(args.approval_id, safe="")
    return _request_json(transport, token, "POST", f"/api/v1/drafts/{did}/policy-check")


def _cmd_draft_send(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    route = str(args.route)
    rule_id = getattr(args, "rule_id", None)
    cycle_key = getattr(args, "cycle_key", None)
    expected_sha256 = getattr(args, "expected_sha256", None)
    idem_key = getattr(args, "idempotency_key", None)

    if route == "scheduled_profile" and (not rule_id or not cycle_key):
        raise CliError(
            "validation_error",
            "scheduled_profile route requires both --rule-id and --cycle-key",
            error_hint=_build_hint(
                "Thiếu --rule-id hoặc --cycle-key cho scheduled_profile",
                "Gửi tự động theo lịch bắt buộc khóa chống trùng chu kỳ.",
                "Truyền đủ --rule-id <id> và --cycle-key <YYYY-Www>.",
            ),
        )
    if route == "chat_confirm_standard" and not expected_sha256:
        raise CliError(
            "validation_error",
            "chat_confirm_standard route requires --expected-sha256 from draft-get / policy-check",
            error_hint=_build_hint(
                "Thiếu --expected-sha256 cho chat_confirm_standard",
                "Gửi tương tác qua chat bắt buộc đối khớp mã băm nội dung mới nhất.",
                "Chạy policy-check để lấy content_sha256 và truyền --expected-sha256 <hex>.",
            ),
        )

    did = urllib.parse.quote(args.approval_id, safe="")
    path = f"/api/v1/drafts/{did}/policy-send"
    payload: dict[str, Any] = {"policy_route": route}
    if rule_id:
        payload["rule_id"] = rule_id
    if cycle_key:
        payload["cycle_key"] = cycle_key
    if expected_sha256:
        payload["expected_content_sha256"] = expected_sha256
    if idem_key:
        payload["idempotency_key"] = idem_key
    if getattr(args, "dry_run", False):
        return {"dry_run": True, "command": "draft-send", "method": "POST", "path": path, "body": payload}
    return _request_json(transport, token, "POST", path, body=payload)


def _cmd_audit_log(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    params: dict[str, str] = {"limit": str(args.limit)}
    if getattr(args, "actor", None):
        params["actor_role"] = args.actor
    if getattr(args, "status", None):
        params["status"] = args.status
    qs = urllib.parse.urlencode(params)
    return _request_json(transport, token, "GET", f"/api/v1/ops/audit-log?{qs}")


def _cmd_feedback_list(args: argparse.Namespace, transport: tuple[str, str], token: str, _state_dir: Path) -> Any:
    qs = urllib.parse.urlencode({"limit": str(args.limit)})
    return _request_json(transport, token, "GET", f"/api/v1/ops/feedback?{qs}")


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
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=f"Emit structured JSON output to stdout (or set {ENV_OUTPUT_KEY}=json)")
    common.add_argument("--lang", choices=["vi", "en"], default=argparse.SUPPRESS, help="Human output language (vi|en)")
    common.add_argument("--token-role", choices=["auto", "interactive", "background"], default=argparse.SUPPRESS, help="Dual-token selection role (auto|interactive|background)")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Simulate write commands without mutating server")
    common.add_argument("--telemetry-office", default=argparse.SUPPRESS, help="Office directory path for reports/cli_telemetry.jsonl")
    common.add_argument("--no-telemetry", action="store_true", default=argparse.SUPPRESS, help="Disable JSONL telemetry recording")
    common.add_argument("--reset-retry-guard", action="store_true", default=argparse.SUPPRESS, help="Reset MAX_FIX_ROUNDS circuit breaker (requires --approval-ref)")
    common.add_argument("--approval-ref", default=argparse.SUPPRESS, help="Human approval code for --reset-retry-guard (e.g., CEO-01)")

    parser = _JsonArgumentParser(
        prog="fac_email_cli.py",
        description="EmailBridge v4.3.0 Agent-First zero-token AI CLI over HTTPS Tailscale or Unix domain socket.",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="<subcommand>")

    sub.add_parser("capabilities", parents=[common], help="Query server API phase, 32-command contract, and policy/upload limits").set_defaults(handler=_cmd_capabilities)
    sub.add_parser("doctor", parents=[common], help="Check server /health detail with AI Bearer auth").set_defaults(handler=_cmd_doctor)
    sub.add_parser("accounts", parents=[common], help="List connected Gmail accounts stored in EmailBridge").set_defaults(handler=_cmd_accounts)

    p_stats = sub.add_parser("stats", parents=[common], help="Inspect sync progress, remote Gmail totals, and Acer SQLite size")
    p_stats.add_argument("--refresh", action="store_true", help="Fetch fresh messagesTotal/threadsTotal from Gmail profile first")
    p_stats.set_defaults(handler=_cmd_stats)

    p_sync = sub.add_parser("sync", parents=[common], help="Trigger on-demand account sync")
    p_sync.add_argument("--account", default="all", help="Account UUID or 'all' (default: all)")
    p_sync.set_defaults(handler=_cmd_sync)

    p_search = sub.add_parser("search", parents=[common], help="Search or filter threads via FTS5, category, sender domain, review status, or triage state")
    p_search.add_argument("--query", default=None, help="Optional FTS5/trigram search query string")
    p_search.add_argument("--account", default=None, help="Account UUID or 'all'")
    p_search.add_argument("--label", default=None, help="Filter by label ID (e.g. UNREAD, INBOX)")
    p_search.add_argument("--priority", choices=["P0", "P1", "P2", "P3"], default=None, help="Filter by AI priority")
    p_search.add_argument("--proposed", choices=["none", "archive", "trash"], default=None, help="Filter by proposed triage action")
    p_search.add_argument("--note-prefix", default=None, help="Filter by ai_triage_note prefix")
    p_search.add_argument("--since", type=int, default=None, help="Minimum epoch timestamp (seconds)")
    p_search.add_argument("--needs-triage", action="store_true", help="Only return threads not yet AI-triaged for their newest message")
    p_search.add_argument("--category", choices=["knowledge", "newsletter", "action", "trash", "archive", "other"], default=None, help="Filter by triage_category")
    p_search.add_argument("--domain", default=None, help="Filter by last_sender_domain")
    p_search.add_argument("--review-status", choices=["unreviewed", "approved", "rejected"], default=None, help="Filter by ceo_review_status")
    p_search.add_argument("--due-before", type=int, default=None, help="Filter threads with action_due_at <= epoch")
    p_search.add_argument("--cursor", default=None, help="Composite cursor (<last_ts:thread_pk>)")
    p_search.add_argument("--limit", type=int, default=20, help="Page size (default: 20)")
    p_search.set_defaults(handler=_cmd_search)

    p_triage = sub.add_parser("triage", parents=[common], help="Fetch clean latest_text batch for triage")
    p_triage.add_argument("--account", default=None, help="Account UUID or 'all'")
    p_triage.add_argument("--cursor", default=None, help="Composite cursor (<last_ts:thread_pk>)")
    p_triage.add_argument("--limit", type=int, default=3, help="Batch size (default: 3, max: 3)")
    p_triage.add_argument("--needs-triage", action="store_true", help="Only fetch threads needing fresh AI triage")
    p_triage.set_defaults(handler=_cmd_triage)

    p_tr_read = sub.add_parser("thread-read", parents=[common], help="Read scrubbed thread detail, messages, and attachments")
    p_tr_read.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_tr_read.set_defaults(handler=_cmd_thread_read)

    p_res_url = sub.add_parser("resolve-url", parents=[common], help="Resolve a Gmail web URL into a local scrubbed thread")
    p_res_url.add_argument("--url", required=True, help="Gmail thread URL (https://mail.google.com/mail/...)")
    p_res_url.add_argument("--account", default=None, help="Optional account UUID hint")
    p_res_url.set_defaults(handler=_cmd_resolve_url)

    p_att_list = sub.add_parser("attachment-list", parents=[common], help="List attachment metadata for a thread")
    p_att_list.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_att_list.set_defaults(handler=_cmd_attachment_list)

    p_att_get = sub.add_parser("attachment-get", parents=[common], help="Download an attachment to local disk with path containment")
    p_att_get.add_argument("--attachment", type=int, required=True, help="Attachment ID (attachment_id)")
    p_att_get.add_argument("--out-dir", default=None, help="Directory to write file using sanitized server filename")
    p_att_get.add_argument("--out", default=None, help="Explicit output file path (without '..')")
    p_att_get.add_argument("--force", action="store_true", help="Allow overwriting existing file")
    p_att_get.set_defaults(handler=_cmd_attachment_get)

    p_s_stats = sub.add_parser("sender-stats", parents=[common], help="List top sender emails and domains by thread count and size")
    p_s_stats.add_argument("--account", default=None, help="Optional account UUID filter")
    p_s_stats.add_argument("--domain", default=None, help="Optional sender domain filter")
    p_s_stats.add_argument("--limit", type=int, default=30, help="Max rows (default: 30)")
    p_s_stats.set_defaults(handler=_cmd_sender_stats)

    p_sp_list = sub.add_parser("sender-profile-list", parents=[common], help="List configured sender VIP/newsletter/promo classification profiles")
    p_sp_list.add_argument("--account", default=None, help="Optional account UUID filter")
    p_sp_list.set_defaults(handler=_cmd_sender_profile_list)

    p_sp_set = sub.add_parser("sender-profile-set", parents=[common], help="Create or update a sender/domain classification profile")
    p_sp_set.add_argument("--account", required=True, help="Account UUID")
    p_sp_set.add_argument("--match-kind", required=True, choices=["email", "domain"], help="Match email or domain")
    p_sp_set.add_argument("--match-value", required=True, help="Normalized email address or domain")
    p_sp_set.add_argument("--classification", required=True, choices=["vip", "colleague", "vendor", "newsletter", "promo_spam", "automated"], help="Sender classification")
    p_sp_set.add_argument("--default-priority", choices=["P0", "P1", "P2", "P3"], default=None, help="Optional default priority")
    p_sp_set.add_argument("--default-proposed", choices=["none", "archive", "trash"], default=None, help="Optional default proposed action")
    p_sp_set.add_argument("--notes", default="", help="Optional profile note")
    p_sp_set.set_defaults(handler=_cmd_sender_profile_set)

    p_ai_triage = sub.add_parser("ai-triage", parents=[common], help="Record AI priority, category, summary, and proposed action")
    p_ai_triage.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_ai_triage.add_argument("--priority", required=True, choices=["P0", "P1", "P2", "P3"], help="AI priority")
    p_ai_triage.add_argument("--proposed", required=True, choices=["none", "archive", "trash"], help="Proposed triage action")
    p_ai_triage.add_argument("--note", default=None, help="Optional triage note")
    p_ai_triage.add_argument("--category", choices=["knowledge", "newsletter", "action", "trash", "archive", "other"], default=None, help="Structured triage_category")
    p_ai_triage.add_argument("--summary", default=None, help="Concise executive AI summary")
    p_ai_triage.add_argument("--rationale", default=None, help="Why AI chose this priority/category")
    p_ai_triage.add_argument("--confidence", type=int, default=None, help="Confidence score 0..100")
    p_ai_triage.add_argument("--due-at", type=int, default=None, help="Action deadline epoch seconds")
    p_ai_triage.set_defaults(handler=_cmd_ai_triage)

    p_ai_batch = sub.add_parser("ai-triage-batch", parents=[common], help="Submit 1..50 structured triage items from JSON file or stdin ('-')")
    p_ai_batch.add_argument("--file", required=True, help="JSON file path or '-' for stdin")
    p_ai_batch.set_defaults(handler=_cmd_ai_triage_batch)

    p_lbl_list = sub.add_parser("label-list", parents=[common], help="List synced system and user labels for an account")
    p_lbl_list.add_argument("--account", required=True, help="Account UUID")
    p_lbl_list.set_defaults(handler=_cmd_label_list)

    p_lbl_create = sub.add_parser("label-create", parents=[common], help="Create a new user label in Gmail and local store")
    p_lbl_create.add_argument("--account", required=True, help="Account UUID")
    p_lbl_create.add_argument("--name", required=True, help="New non-reserved user label name")
    p_lbl_create.set_defaults(handler=_cmd_label_create)

    p_lbl_ren = sub.add_parser("label-rename", parents=[common], help="Rename an existing user label in Gmail and local store")
    p_lbl_ren.add_argument("--account", required=True, help="Account UUID")
    p_lbl_ren.add_argument("--label-id", required=True, help="Existing user gmail_label_id")
    p_lbl_ren.add_argument("--name", required=True, help="New non-reserved user label name")
    p_lbl_ren.set_defaults(handler=_cmd_label_rename)

    p_label = sub.add_parser("label", parents=[common], help="Add or remove a user label on a thread")
    p_label.add_argument("--thread", type=int, required=True, help="Thread primary key (thread_pk)")
    p_label.add_argument("--op", required=True, choices=["add_label", "remove_label"], help="Label operation kind")
    p_label.add_argument("--label-id", required=True, help="User Gmail label ID")
    p_label.set_defaults(handler=_cmd_label)

    p_d_list = sub.add_parser("draft-list", parents=[common], help="List drafts by status (default all)")
    p_d_list.add_argument("--status", choices=["pending_ceo", "approved_sending", "sent", "dismissed", "synced_externally", "failed"], default=None, help="Filter by status")
    p_d_list.set_defaults(handler=_cmd_draft_list)

    p_d_get = sub.add_parser("draft-get", parents=[common], help="Read a single draft detail including HTML preview and attachments")
    p_d_get.add_argument("--approval-id", required=True, help="Draft approval UUID")
    p_d_get.set_defaults(handler=_cmd_draft_get)

    p_d_att = sub.add_parser("draft-attach", parents=[common], help="Upload a staging attachment (<= 10 MiB) for a draft")
    p_d_att.add_argument("--account", required=True, help="Account UUID")
    p_d_att.add_argument("--file", required=True, help="Local file path to upload")
    p_d_att.set_defaults(handler=_cmd_draft_attach)

    p_draft = sub.add_parser("draft-create", parents=[common], help="Create a pending_ceo email draft (plain/markdown, attachments, reply_all, forward)")
    p_draft.add_argument("--account", required=True, help="Account UUID")
    p_draft.add_argument("--thread", type=int, default=None, help="Optional thread_pk for reply")
    p_draft.add_argument("--subject", required=True, help="Draft subject")
    p_draft.add_argument("--to", action="append", default=[], help="Recipient email (auto-selected if omitted on new_or_reply/reply_all)")
    p_draft.add_argument("--cc", action="append", default=[], help="CC email (repeatable or comma-separated)")
    p_draft.add_argument("--body-file", required=True, help="Path to UTF-8 text/Markdown body file")
    p_draft.add_argument("--format", choices=["plain", "markdown"], default="plain", help="Draft body format (default: plain)")
    p_draft.add_argument("--attach", action="append", default=[], help="Staged upload_id from draft-attach (repeatable, max 5)")
    p_draft.add_argument("--draft-kind", choices=["new_or_reply", "reply_all", "forward"], default="new_or_reply", help="Draft composition mode")
    p_draft.add_argument("--source-message", type=int, default=None, help="Source message_pk for reply_all or forward")
    p_draft.add_argument("--forward-attachment", action="append", type=int, default=[], help="Existing attachment_id from source message to forward (repeatable)")
    p_draft.set_defaults(handler=_cmd_draft_create)

    p_d_upd = sub.add_parser("draft-update", parents=[common], help="Update AI-owned pending_ceo draft text, format, recipients, or attachments")
    p_d_upd.add_argument("--approval-id", required=True, help="Draft approval UUID")
    p_d_upd.add_argument("--subject", default=None, help="Updated subject")
    p_d_upd.add_argument("--to", action="append", default=None, help="Replacement To list (repeatable/comma-separated)")
    p_d_upd.add_argument("--cc", action="append", default=None, help="Replacement CC list (repeatable/comma-separated)")
    p_d_upd.add_argument("--body-file", default=None, help="Path to updated UTF-8 body file")
    p_d_upd.add_argument("--format", choices=["plain", "markdown"], default=None, help="Updated body format")
    p_d_upd.add_argument("--attach", action="append", default=None, help="Replacement upload_ids (repeatable)")
    p_d_upd.add_argument("--clear-attachments", action="store_true", help="Remove all staged attachments from draft")
    p_d_upd.set_defaults(handler=_cmd_draft_update)

    p_d_dis = sub.add_parser("draft-dismiss", parents=[common], help="Dismiss an AI-owned pending_ceo draft")
    p_d_dis.add_argument("--approval-id", required=True, help="Draft approval UUID")
    p_d_dis.add_argument("--note", default=None, help="Optional reason/feedback note")
    p_d_dis.set_defaults(handler=_cmd_draft_dismiss)

    p_pl = sub.add_parser("policy-list", parents=[common], help="List active CEO SendPolicy rules and hourly quota flags")
    p_pl.add_argument("--account", default=None, help="Optional account UUID scope")
    p_pl.set_defaults(handler=_cmd_policy_list)

    p_pc = sub.add_parser("policy-check", parents=[common], help="Evaluate send-policy eligibility and content SHA-256 for a draft")
    p_pc.add_argument("--approval-id", required=True, help="Draft approval UUID")
    p_pc.set_defaults(handler=_cmd_policy_check)

    p_ds = sub.add_parser("draft-send", parents=[common], help="Send an eligible draft via CEO-approved policy route (scheduled_profile|whitelist|chat_confirm_standard)")
    p_ds.add_argument("--approval-id", required=True, help="Draft approval UUID")
    p_ds.add_argument("--route", required=True, choices=["scheduled_profile", "whitelist", "chat_confirm_standard"], help="Policy execution route")
    p_ds.add_argument("--rule-id", default=None, help="Scheduled profile rule UUID")
    p_ds.add_argument("--cycle-key", default=None, help="Scheduled cycle deduplication key (e.g., 2026-W50)")
    p_ds.add_argument("--expected-sha256", default=None, help="Expected draft content_sha256 (required for chat_confirm_standard)")
    p_ds.add_argument("--idempotency-key", default=None, help="Optional client idempotency key")
    p_ds.set_defaults(handler=_cmd_draft_send)

    p_aud = sub.add_parser("audit-log", parents=[common], help="Inspect persistent AI/CEO action audit trail")
    p_aud.add_argument("--actor", choices=["ai_agent", "ceo"], default=None, help="Filter by actor_role")
    p_aud.add_argument("--status", default=None, help="Filter by action status")
    p_aud.add_argument("--limit", type=int, default=50, help="Max entries (default: 50)")
    p_aud.set_defaults(handler=_cmd_audit_log)

    p_fb = sub.add_parser("feedback-list", parents=[common], help="Read CEO rejection/dismiss feedback notes for AI learning")
    p_fb.add_argument("--limit", type=int, default=50, help="Max items (default: 50)")
    p_fb.set_defaults(handler=_cmd_feedback_list)

    p_digest = sub.add_parser("sec-digest", parents=[common], help="Fetch compact security/ops digest")
    p_digest.add_argument("--max-lines", type=int, default=30, help="Max digest lines (default: 30, max: 30)")
    p_digest.set_defaults(handler=_cmd_sec_digest)

    return parser


def _format_output(command: str, data: Any, as_json: bool, max_lines: int = MAX_DIGEST_LINES, lang: str = "vi") -> str:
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
            cp_tag = " [resuming]" if (lang == "en" and a.get("has_reconcile_checkpoint")) else (" [đang tải tiếp]" if a.get("has_reconcile_checkpoint") else "")
            rm_str = f"/{rm}" if rm is not None else ""
            rt_str = f"/{rt}" if rt is not None else ""
            if lang == "en":
                lines.append(
                    f"{a.get('email')} | {a.get('sync_status')}{cp_tag} | "
                    f"msgs: {sm}{rm_str} ({_fmt_pct(sm, rm)}) | "
                    f"threads: {st}{rt_str} ({unr} unread) | "
                    f"Gmail raw: {_fmt_bytes(a.get('synced_raw_size_bytes'))} | "
                    f"Text: {_fmt_bytes(a.get('synced_text_size_bytes'))}"
                )
            else:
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
            t_progress = f"{t_sm} ({known}/{len(accounts)} {'mailboxes with Gmail total' if lang == 'en' else 'hòm có tổng Gmail'})"
        else:
            t_progress = str(t_sm)
        if lang == "en":
            lines.append(
                f"SYSTEM TOTAL | msgs: {t_progress} | "
                f"threads: {totals.get('synced_threads_count', 0)} ({totals.get('unread_threads_count', 0)} unread) | "
                f"Gmail raw: {_fmt_bytes(totals.get('synced_raw_size_bytes'))} | "
                f"Text: {_fmt_bytes(totals.get('synced_text_size_bytes'))}"
            )
            lines.append(
                f"CLASSIFICATION | Knowledge: {totals.get('knowledge_labeled_threads', 0)} threads | "
                f"Trash proposed: {totals.get('trash_proposed_threads', 0)} threads "
                f"({_fmt_bytes(totals.get('trash_proposed_raw_size_bytes'))} Gmail raw)"
            )
            lines.append(
                f"ACER DISK (SQLite) | db: {_fmt_bytes(storage.get('db_file_bytes'))} | "
                f"wal: {_fmt_bytes(storage.get('wal_file_bytes'))} | "
                f"disk total: {_fmt_bytes(storage.get('total_sqlite_bytes'))} | "
                f"pages: {_fmt_bytes(storage.get('sqlite_logical_bytes'))}"
            )
        else:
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
                f"ĐĨA ACER (SQLite) | db: {_fmt_bytes(storage.get('db_file_bytes'))} | "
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
        return "\n".join(lines) if lines else ("(no accounts connected)" if lang == "en" else "(chưa kết nối tài khoản nào)")
    if command == "search" and isinstance(data, dict):
        items = data.get("items", [])
        lines = [
            f"{'Showing' if lang == 'en' else 'Hiển thị'} {len(items)} / ~{data.get('total_approx', 0)} "
            f"{'threads' if lang == 'en' else 'luồng'} | "
            f"{'Group size' if lang == 'en' else 'Dung lượng nhóm'}: {_fmt_bytes(data.get('total_size_bytes'))}"
        ]
        for t in items:
            prio = t.get("ai_priority") or "-"
            cat = t.get("triage_category") or "-"
            rev = t.get("ceo_review_status") or "unreviewed"
            lines.append(
                f"#{t.get('thread_pk')} [{t.get('email')}] [{prio}/{cat}/{t.get('proposed_action')}/{rev}] "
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
    secrets_to_redact: list[str] = []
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

        token_role = str(getattr(args, "token_role", "auto"))
        secrets_to_redact = _collect_loaded_secrets(mcp_env)
        token = _require_token(mcp_env, role=token_role)
        if token not in secrets_to_redact:
            secrets_to_redact.append(token)
        transport = _resolve_transport(args, mcp_env)
        result = args.handler(args, transport, token, state_dir)

        _record_retry_outcome(guard_path, command_name, None, None, dry_run=dry_run)

        env_json = os.environ.get(ENV_OUTPUT_KEY, "").strip().lower() == "json"
        as_json = bool(getattr(args, "json", False) or env_json)
        digest_cap = int(getattr(args, "max_lines", MAX_DIGEST_LINES))
        lang = str(getattr(args, "lang", "vi"))
        sys.stdout.write(_redact_str(_format_output(command_name, result, as_json, digest_cap, lang), secrets_to_redact) + "\n")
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
            _record_retry_outcome(guard_path, command_name, err, err.code, dry_run=dry_run)
        exit_code = _emit_error(err, secret=secrets_to_redact or token)
        return exit_code
    except Exception as exc:  # pragma: no cover - defensive fallback
        error_code = "unexpected_error"
        if guard_path is not None:
            _record_retry_outcome(guard_path, command_name, None, error_code, dry_run=dry_run)
        exit_code = _emit_error(CliError("unexpected_error", str(exc)), secret=secrets_to_redact or token)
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
