"""mcp-shield — security primitives for Model Context Protocol servers.

This is the public surface. The four primitives that address the four bug
classes flagged by the Blackwell Systems 2026-06 audit (54 MCPs / 20 bugs):

1. :func:`audit_tool_call` — JSONL audit log per tool call (bug class 3).
2. :func:`validate_input` — JSON-schema input validation (bug class 4-adj).
3. :func:`sanitize_output` — prompt-injection scrub on tool output (bug class 2).
4. :class:`ShieldedTool` / :func:`shield_tool` — isError-compliance wrapper
   so FastMCP sets ``isError: true`` on the wire (bug class 1).

Plus :func:`require_scope` — OAuth 2.1 bearer-token + scope enforcement
(bug class 4).

Everything is MIT-licensed, stdlib-only where possible, and fail-open (a
broken audit sink never breaks the tool).
"""

__version__ = "0.1.0"

from typing import Any

from .audit import (
    AuditConfig,
    AuditRecord,
    audit_tool_call,
    tail_audit_log,
)
from .exceptions import (
    ShieldAuthError,
    ShieldConfigError,
    ShieldError,
    ShieldInjectionDetected,
    ShieldValidationError,
)
from .sanitize import (
    INJECTION_PATTERNS,
    SanitizationResult,
    sanitize_output,
)
from .shield import (
    ShieldedTool,
    shield_tool,
)
from .validate import validate_input

__all__ = [
    "INJECTION_PATTERNS",
    "AuditConfig",
    "AuditRecord",
    "SanitizationResult",
    "ShieldAuthError",
    "ShieldConfigError",
    "ShieldError",
    "ShieldInjectionDetected",
    "ShieldValidationError",
    "ShieldedTool",
    "__version__",
    "audit_tool_call",
    "main",
    "mcp",
    "sanitize_output",
    "shield_tool",
    "tail_audit_log",
    "validate_input",
]


def __getattr__(name: str) -> Any:  # pragma: no cover - import side effect
    if name in {"main", "mcp"}:
        from . import server  # noqa: PLC0415

        return getattr(server, name)
    raise AttributeError(f"module 'mcp_shield' has no attribute {name!r}")
