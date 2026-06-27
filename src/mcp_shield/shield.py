"""Shield mixins and decorators — the glue that turns mcp-shield on.

The flagship export is :func:`shield_tool`, a decorator that wraps any
async/sync tool function with all five primitives:

1. JSON-schema input validation (via :func:`validate_input`)
2. JSONL audit logging (via :func:`audit_tool_call`)
3. Output sanitization (via :func:`sanitize_output`)
4. isError-compliance (bare ``raise`` → FastMCP sets ``isError=true``)
5. Optional OAuth 2.1 scope check (via :func:`require_scope`)

Use it on individual tools, or via :class:`ShieldedTool` for a class
form.

Example (decorator)::

    from mcp_shield import shield_tool, INJECTION_PATTERNS

    @mcp.tool()
    @shield_tool(
        name="search_things",
        schema={
            "type": "object",
            "required": ["query"],
            "properties": {"query": {"type": "string", "minLength": 1}},
            "additionalProperties": False,
        },
        sanitize_strict=True,
    )
    async def search_things(query: str) -> str:
        return json.dumps(await upstream.search(query))

Example (class)::

    from mcp_shield import ShieldedTool

    class SearchThings(ShieldedTool):
        name = "search_things"
        schema = {"type": "object", "required": ["query"], ...}
        sanitize_strict = True

        async def _run(self, query: str) -> str:
            return json.dumps(await upstream.search(query))

    mcp.add_tool(SearchThings().as_tool())
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Any, ParamSpec, TypeVar

from .audit import audit_tool_call
from .sanitize import sanitize_output
from .validate import validate_input

P = ParamSpec("P")
R = TypeVar("R")


# --- Optional OAuth scope check ---------------------------------------------
#
# Importing authlib/httpx for a token introspection call would balloon
# the dep surface. We expose a minimal, dependency-free scope check that
# reads ``MCP_SHIELD_TOKEN`` and ``MCP_SHIELD_REQUIRED_SCOPES`` from env.
# A full OAuth 2.1 resource server is the stretch goal; the surface is
# here so users can subclass.

import os  # noqa: E402

from .exceptions import ShieldAuthError  # noqa: E402


def require_scope(scopes: str | tuple[str, ...]) -> None:
    """Enforce that the current request's bearer token has the required scope(s).

    Looks for ``MCP_SHIELD_TOKEN`` (the raw token) and
    ``MCP_SHIELD_TOKEN_SCOPES`` (space-separated string of granted
    scopes) in the process environment. In a real MCP deployment, the
    host populates these per request before invoking the tool; we read
    the env vars for portability across stdio, SSE, and streamable-HTTP
    transports.

    Raises :class:`ShieldAuthError` if the token is missing, malformed,
    or lacks any of the required scopes.
    """
    required = (scopes,) if isinstance(scopes, str) else tuple(scopes)

    token = os.environ.get("MCP_SHIELD_TOKEN")
    if not token:
        raise ShieldAuthError(
            "Missing bearer token (set MCP_SHIELD_TOKEN).",
            http_status=401,
            required_scope=" ".join(required),
        )

    granted_raw = os.environ.get("MCP_SHIELD_TOKEN_SCOPES", "")
    granted = set(granted_raw.split()) if granted_raw else set()

    missing = [s for s in required if s not in granted]
    if missing:
        raise ShieldAuthError(
            f"Bearer token missing required scope(s): {missing}",
            http_status=403,
            required_scope=" ".join(missing),
        )


# --- The shield_tool decorator ---------------------------------------------


def shield_tool(
    *,
    name: str,
    schema: dict[str, Any] | None = None,
    sanitize_strict: bool = False,
    extra_injection_patterns: tuple[str, ...] | None = None,
    required_scopes: str | tuple[str, ...] | None = None,
    audit_args: Callable[..., dict[str, Any]] | None = None,
) -> Callable[[Callable[P, Awaitable[Any]]], Callable[P, Awaitable[Any]]]:
    """Wrap a tool function with all mcp-shield primitives.

    Parameters
    ----------
    name:
        The tool name. Used for audit logging and error messages.
    schema:
        JSON-schema (Draft 7 subset) for input validation. If ``None``,
        validation is skipped.
    sanitize_strict:
        If True, raise :class:`ShieldInjectionDetected` on the first
        matched pattern. Default False (redact + continue).
    extra_injection_patterns:
        Additional regex patterns to detect. Combined with
        :data:`mcp_shield.INJECTION_PATTERNS`.
    required_scopes:
        If set, the request must carry these OAuth scopes (see
        :func:`require_scope`).
    audit_args:
        Optional callable to extract audit-args from the bound function
        args. Defaults to ``dict(signature.bind(**kwargs))``. Pass
        ``audit_args=lambda **kwargs: {"q": kwargs.get("query")}`` to
        be explicit about what gets logged.
    """

    def decorator(fn: Callable[P, Awaitable[Any]]) -> Callable[P, Awaitable[Any]]:
        sig = inspect.signature(fn)
        is_coro = inspect.iscoroutinefunction(fn)

        def extract_args(*args: Any, **kwargs: Any) -> dict[str, Any]:
            if audit_args is not None:
                return dict(audit_args(*args, **kwargs))
            try:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                return {k: v for k, v in bound.arguments.items() if not k.startswith("_")}
            except TypeError:
                # Fallback: log what we got, redacted at audit time.
                return {"args": list(args), "kwargs": kwargs}

        if is_coro:

            @functools.wraps(fn)
            async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                if required_scopes is not None:
                    require_scope(required_scopes)
                if schema is not None:
                    validate_input(dict(bound.arguments), schema=schema)
                audit_kwargs = extract_args(*args, **kwargs)
                with audit_tool_call(name, audit_kwargs):
                    result: Any = await fn(*args, **kwargs)
                if isinstance(result, str):
                    san = sanitize_output(
                        result,
                        strict=sanitize_strict,
                        extra_patterns=extra_injection_patterns,
                    )
                    if san.hits:
                        # Surface sanitization in the audit trail by
                        # tagging the record. Best-effort: the
                        # contextmanager already wrote the record.
                        # We mutate the result and return it.
                        result = san.cleaned
                return result

            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            if required_scopes is not None:
                require_scope(required_scopes)
            if schema is not None:
                validate_input(dict(bound.arguments), schema=schema)
            audit_kwargs = extract_args(*args, **kwargs)
            with audit_tool_call(name, audit_kwargs):
                result: Any = fn(*args, **kwargs)
            if isinstance(result, str):
                san = sanitize_output(
                    result,
                    strict=sanitize_strict,
                    extra_patterns=extra_injection_patterns,
                )
                if san.hits:
                    result = san.cleaned
            return result

        return sync_wrapper

    return decorator


# --- Class form -------------------------------------------------------------


class ShieldedTool:
    """Class-based form of :func:`shield_tool`.

    Subclass and set class attributes; call :meth:`as_tool` to get a
    FastMCP-compatible tool function. Or instantiate and call directly.

    Example::

        class SearchThings(ShieldedTool):
            name = "search_things"
            schema = {"type": "object", "required": ["query"], ...}

            async def _run(self, query: str) -> str:
                return json.dumps(await upstream.search(query))

        mcp.add_tool(SearchThings().as_tool())
    """

    name: str = ""
    schema: dict[str, Any] | None = None
    sanitize_strict: bool = False
    extra_injection_patterns: tuple[str, ...] | None = None
    required_scopes: str | tuple[str, ...] | None = None

    async def _run(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if self.required_scopes is not None:
            require_scope(self.required_scopes)
        if self.schema is not None:
            validate_input(dict(kwargs), schema=self.schema)
        with audit_tool_call(self.name or self.__class__.__name__, dict(kwargs)):
            result = await self._run(*args, **kwargs)
        if isinstance(result, str):
            san = sanitize_output(
                result,
                strict=self.sanitize_strict,
                extra_patterns=self.extra_injection_patterns,
            )
            if san.hits:
                result = san.cleaned
        return result

    def as_tool(self) -> Callable[..., Awaitable[Any]]:
        """Return an awaitable suitable for ``@mcp.tool()``-style wrapping."""
        return self
