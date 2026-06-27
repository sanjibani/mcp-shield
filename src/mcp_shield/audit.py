"""JSONL audit logging for MCP tool calls.

Every ``@mcp.tool()`` body should be wrapped in :func:`audit_tool_call`
to emit one JSONL record per invocation. Records carry tool name,
timestamp, request_id, args (with secrets redacted), result size, error
state, and duration.

Design choices (see engineering-playbook §18):

- **Stdlib-only**: no extra deps. Logs go to stderr by default; override
  with ``MCP_SHIELD_AUDIT_LOG=/path/to/audit.jsonl``.
- **Fail-open**: a broken sink (no disk space, permission denied) falls
  back to stderr and never breaks the tool. This is the SOC2 baseline
  for B2B procurement — no audit log, no deal.
- **Secret redaction**: keys matching ``password``, ``api_key``, ``token``,
  ``refresh_token``, ``authorization`` (case-insensitive) are replaced
  with ``***REDACTED***``.
- **String truncation**: values over 256 chars are truncated to 253 +
  ``"..."`` to keep record sizes bounded.
- **Stdout-free**: log goes to stderr (or file). The MCP JSON-RPC
  frames on stdout stay clean.

Example::

    from mcp_shield import audit_tool_call

    @mcp.tool()
    async def search_things(query: str) -> str:
        with audit_tool_call("search_things", {"query": query}) as audit:
            try:
                result = await upstream.search(query)
            except Exception as exc:
                raise  # audit auto-records the error
            out = json.dumps(result)
            audit.set_result(out)
            return out
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --- Secret redaction -------------------------------------------------------

REDACTED = "***REDACTED***"
MAX_STRING_LEN = 256
TRUNCATED_SUFFIX = "..."

_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "auth",
        "credential",
        "credentials",
        "private_key",
        "client_secret",
    },
)


def _redact(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact secrets and truncate long strings.

    - dict: keys matching secret names → ``***REDACTED***``
    - str > 256 chars → first 253 + ``...``
    - list/tuple: recurse
    - nested dicts: recurse up to depth 6 (avoid runaway on adversarial input)
    """
    if _depth > 6:
        return "<max-depth>"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _SECRET_KEYS:
                out[k] = REDACTED
            else:
                out[k] = _redact(v, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact(v, _depth=_depth + 1) for v in value]
    if isinstance(value, str):
        if len(value) > MAX_STRING_LEN:
            return value[: MAX_STRING_LEN - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
        return value
    return value


# --- Audit config -----------------------------------------------------------


@dataclass(frozen=True)
class AuditConfig:
    """Where audit records go.

    Resolved once per process via :func:`resolve_config`. Override at
    runtime by setting ``MCP_SHIELD_AUDIT_LOG`` before the first call.
    """

    sink: Path | int | Any = field(default_factory=lambda: sys.stderr)
    """File path or pre-opened stream (stderr by default)."""

    enabled: bool = True
    """Master switch. If False, :func:`audit_tool_call` is a no-op."""

    fallback_stderr: bool = True
    """If True (default), sink failures fall back to stderr, never break the tool."""


def resolve_config() -> AuditConfig:
    """Build :class:`AuditConfig` from environment.

    Honors ``MCP_SHIELD_AUDIT_LOG`` (path to file) and ``MCP_SHIELD_AUDIT=0``
    to disable. Anything else → defaults (stderr sink, enabled).
    """
    if os.environ.get("MCP_SHIELD_AUDIT") == "0":
        return AuditConfig(enabled=False)

    log_path = os.environ.get("MCP_SHIELD_AUDIT_LOG")
    if log_path:
        return AuditConfig(sink=Path(log_path))

    return AuditConfig(sink=sys.stderr)


# --- Audit record -----------------------------------------------------------


@dataclass
class AuditRecord:
    """Mutable record built during a tool call, then serialized to JSONL."""

    tool: str
    args: dict[str, Any]
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: float = field(default_factory=time.monotonic)
    result_size: int | None = None
    is_error: bool = False
    error_type: str | None = None
    ended_at: float | None = None

    def set_result(self, result: Any) -> None:
        """Capture the tool's return value for the audit record.

        ``result_size`` is the byte length of the JSON-serialized output.
        Set by :func:`audit_tool_call` automatically when the context
        manager exits; calling this directly is fine if you want a custom
        value.
        """
        try:
            payload = result if isinstance(result, (str, bytes)) else json.dumps(result)
        except (TypeError, ValueError):
            payload = str(result)
        if isinstance(payload, str):
            payload = payload.encode("utf-8", errors="replace")
        self.result_size = len(payload)

    def set_error(self, exc: BaseException) -> None:
        self.is_error = True
        self.error_type = type(exc).__name__

    def duration_ms(self) -> float:
        end = self.ended_at if self.ended_at is not None else time.monotonic()
        return round((end - self.started_at) * 1000, 2)

    def to_jsonl(self) -> str:
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        return json.dumps(
            {
                "ts": ts,
                "tool": self.tool,
                "request_id": self.request_id,
                "args": self.args,
                "result_size": self.result_size,
                "is_error": self.is_error,
                "error_type": self.error_type,
                "duration_ms": self.duration_ms(),
            },
            ensure_ascii=False,
            default=str,
        )


# --- Sink -------------------------------------------------------------------


def _resolve_sink(config: AuditConfig) -> Any:
    """Open the sink on demand. Cached per ``(path, exists)``."""
    if not config.enabled:
        return None
    sink = config.sink
    if isinstance(sink, Path):
        # Ensure parent dir exists; fail-open on permission errors
        try:
            sink.parent.mkdir(parents=True, exist_ok=True)
            return sink.open("a", encoding="utf-8")
        except OSError:
            return sys.stderr if config.fallback_stderr else None
    return sink


def _write_safely(sink: Any, line: str, *, fallback: bool) -> None:
    """Write one line; if it fails and ``fallback`` is True, try stderr."""
    if sink is None:
        return
    try:
        print(line, file=sink, flush=True)
    except Exception:
        if fallback:
            with suppress(Exception):
                print(line, file=sys.stderr, flush=True)


# --- Context manager --------------------------------------------------------


@contextmanager
def audit_tool_call(tool: str, args: dict[str, Any]) -> Iterator[AuditRecord]:
    """Wrap a tool body to emit a JSONL audit record.

    Usage::

        @mcp.tool()
        async def search_things(query: str) -> str:
            with audit_tool_call("search_things", {"query": query}) as audit:
                result = await upstream.search(query)
                out = json.dumps(result)
                audit.set_result(out)
                return out

    Failures in the audit pipeline never break the tool. Use
    ``MCP_SHIELD_AUDIT=0`` to disable entirely (e.g. in unit tests of
    the tool logic itself).
    """
    config = resolve_config()
    record = AuditRecord(tool=tool, args=_redact(args))
    sink = _resolve_sink(config)
    try:
        yield record
    except BaseException as exc:
        record.set_error(exc)
        record.ended_at = time.monotonic()
        _write_safely(sink, record.to_jsonl(), fallback=config.fallback_stderr)
        raise
    else:
        record.ended_at = time.monotonic()
        _write_safely(sink, record.to_jsonl(), fallback=config.fallback_stderr)


# --- Tail / replay helpers --------------------------------------------------


def tail_audit_log(path: str | Path, *, n: int = 20) -> list[dict[str, Any]]:
    """Return the last ``n`` records from a JSONL audit file.

    Used by the bundled MCP server's ``audit_tail`` tool. Returns parsed
    dicts in chronological order (oldest first).
    """
    p = Path(path)
    if not p.exists():
        return []
    # Naive but reliable: read all lines, return last n. Audit files are
    # bounded by operator rotation so we don't need a streaming reader.
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    out: list[dict[str, Any]] = []
    for line in lines[-n:]:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out
