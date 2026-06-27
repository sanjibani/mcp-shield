"""mcp-shield exceptions — typed hierarchy with structured context.

Pattern: stripe-python / boto3. Each error carries the structured fields
callers need (tool name, request id, etc.) so they can branch on cause,
not just message text. The base class is never raised directly.
"""

from __future__ import annotations

from typing import Any


class ShieldError(Exception):
    """Base exception for all mcp-shield errors.

    Subclasses set their own structured fields. Never raise this directly —
    raise the most specific subclass.
    """

    def __init__(self, message: str, **fields: Any) -> None:
        super().__init__(message)
        self.fields = fields

    def __repr__(self) -> str:
        if not self.fields:
            return f"{type(self).__name__}({str(self)!r})"
        parts = ", ".join(f"{k}={v!r}" for k, v in self.fields.items())
        return f"{type(self).__name__}({str(self)!r}, {parts})"


class ShieldConfigError(ShieldError):
    """mcp-shield itself is misconfigured (bad env var, missing sink, etc.).

    Raised once at startup, not per-tool. Indicates a deploy-time problem
    the operator must fix.
    """


class ShieldValidationError(ShieldError):
    """Tool input failed JSON-schema validation.

    Carries the failing field path and the validator's error message so
    the agent can self-correct.
    """

    def __init__(self, message: str, *, field_path: str, validator_msg: str) -> None:
        super().__init__(message, field_path=field_path, validator_msg=validator_msg)
        self.field_path = field_path
        self.validator_msg = validator_msg


class ShieldInjectionDetected(ShieldError):
    """Output sanitizer detected a prompt-injection pattern.

    The tool result is replaced with a redacted copy; this exception is
    raised only in ``strict=True`` mode. The pattern that matched is in
    ``.pattern``.
    """

    def __init__(self, message: str, *, pattern: str, snippet: str) -> None:
        super().__init__(message, pattern=pattern, snippet=snippet)
        self.pattern = pattern
        self.snippet = snippet


class ShieldAuthError(ShieldError):
    """OAuth 2.1 resource-server rejected the bearer token.

    Raised by :func:`require_scope` when the token is missing, expired,
    or lacks the required scope.
    """

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 401,
        required_scope: str | None = None,
    ) -> None:
        super().__init__(
            message,
            http_status=http_status,
            required_scope=required_scope,
        )
        self.http_status = http_status
        self.required_scope = required_scope
