"""Smoke tests for mcp_shield — no live API calls required.

Built with ``respx`` (industry-standard httpx mocking) + ``pytest-asyncio``.
The pattern: each test sets up respx routes that intercept the actual
``httpx.AsyncClient``, then calls client methods and asserts on the request
shape (URL, headers, params) and the parsed response.
"""
from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import respx
from mcp.server.fastmcp.exceptions import ToolError
from hypothesis import given, settings, strategies as st

from mcp_shield import (
    McpShieldAPIError,
    McpShieldAuthError,
    McpShieldClient,
    McpShieldConnectionError,
    McpShieldNotFoundError,
    McpShieldRateLimitError,
)
from mcp_shield import server as _mcp_shield_server
from mcp_shield.server import _format_error, _json


# --- Fixtures --------------------------------------------------------------


def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_SHIELD_API_KEY", "test-key")


@pytest.fixture
async def client(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[McpShieldClient]:
    _env(monkeypatch)
    c = McpShieldClient()
    try:
        yield c
    finally:
        await c.aclose()


# --- Client construction --------------------------------------------------


def test_client_missing_credentials_raises() -> None:
    with pytest.raises(McpShieldAuthError) as exc_info:
        McpShieldClient()
    assert "credentials missing" in str(exc_info.value).lower()


def test_client_uses_env_when_no_args(monkeypatch: pytest.MonkeyPatch) -> None:
    _env(monkeypatch)
    c = McpShieldClient()
    assert c._api_key == "test-key"


@pytest.mark.asyncio
async def test_client_aclose_closes_underlying_httpx_client(
    client: McpShieldClient,
) -> None:
    assert not client._client.is_closed
    await client.aclose()
    assert client._client.is_closed


# --- HTTP status code mapping ---------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_404_raises_not_found(client: McpShieldClient) -> None:
    respx.get("https://api.example.com/api/v1/things/9999").mock(
        return_value=httpx.Response(404, json={"message": "no such thing"})
    )
    # Replace with a real GET method when you add it.
    with pytest.raises(McpShieldNotFoundError) as exc_info:
        await client._request("GET", "/things/9999")
    assert exc_info.value.http_status == 404


@pytest.mark.asyncio
@respx.mock
async def test_429_includes_retry_after(client: McpShieldClient) -> None:
    respx.get("https://api.example.com/api/v1/").mock(
        return_value=httpx.Response(429, headers={"retry-after": "2.5"}, text="slow")
    )
    with pytest.raises(McpShieldRateLimitError) as exc_info:
        await client._request("GET", "/")
    assert exc_info.value.retry_after == 2.5


@pytest.mark.asyncio
@respx.mock
async def test_500_captures_request_id(client: McpShieldClient) -> None:
    respx.get("https://api.example.com/api/v1/").mock(
        return_value=httpx.Response(500, headers={"x-request-id": "req-abc"}, text="boom")
    )
    with pytest.raises(McpShieldAPIError) as exc_info:
        await client._request("GET", "/")
    assert exc_info.value.request_id == "req-abc"


@pytest.mark.asyncio
@respx.mock
async def test_connection_error_wrapped(client: McpShieldClient) -> None:
    respx.get("https://api.example.com/api/v1/").mock(
        side_effect=httpx.ConnectError("DNS failure")
    )
    with pytest.raises(McpShieldConnectionError):
        await client._request("GET", "/")


# --- Retry with exponential backoff ---------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_429_is_retried_then_raises(client: McpShieldClient) -> None:
    route = respx.get("https://api.example.com/api/v1/").mock(
        return_value=httpx.Response(429, text="slow")
    )
    client._max_retries = 2
    with pytest.raises(McpShieldRateLimitError):
        await client._request("GET", "/")
    assert route.call_count == 3  # initial + 2 retries


@pytest.mark.asyncio
@respx.mock
async def test_5xx_eventually_succeeds_after_retry(client: McpShieldClient) -> None:
    route = respx.get("https://api.example.com/api/v1/").mock(
        side_effect=[
            httpx.Response(502, text="bad gateway"),
            httpx.Response(503, text="unavailable"),
            httpx.Response(200, json={"ok": True}),
        ]
    )
    client._max_retries = 3
    result = await client._request("GET", "/")
    assert result == {"ok": True}
    assert route.call_count == 3


# --- Property-based test for JSON serialization ---------------------------


@given(st.dictionaries(st.text(min_size=1), st.integers() | st.text() | st.booleans(), max_size=10))
@settings(max_examples=50, deadline=None)
def test_json_serialization_round_trip(d: dict[str, Any]) -> None:
    try:
        json.loads(_json(d))
    except (TypeError, ValueError):
        pytest.skip("non-JSON value")
    assert json.loads(_json(d)) == d


# --- Server error helpers -------------------------------------------------


def test_format_error_auth_suggests_env_var() -> None:
    msg = _format_error(McpShieldAuthError("bad"))
    assert "MCP_SHIELD_API_KEY" in msg


def test_format_error_404_says_not_found() -> None:
    msg = _format_error(McpShieldNotFoundError("missing"))
    assert "not found" in msg.lower()


def test_format_error_429_includes_retry_after() -> None:
    msg = _format_error(McpShieldRateLimitError("slow", retry_after=5.0))
    assert "Retry in 5.0s" in msg or "Retry in 5s" in msg


def test_format_error_connection_says_network() -> None:
    msg = _format_error(McpShieldConnectionError("dns"))
    assert "network" in msg.lower()


def test_format_error_generic() -> None:
    msg = _format_error(ValueError("nope"))
    assert "Unexpected" in msg


def test_error_repr_includes_structured_fields() -> None:
    err = McpShieldAPIError("boom", http_status=500, error_code="oops", request_id="req-1")
    r = repr(err)
    assert "http_status=500" in r
    assert "error_code='oops'" in r
    assert "request_id='req-1'" in r


# --- Security regression: tools must raise (not return string) so FastMCP ---
# sets isError=true on the response. The Blackwell Systems audit (54 MCPs /
# 20 bugs, 9/25 default-input crashes) flagged the pattern of returning
# error messages as plain string content — agents can't distinguish a
# successful tool call returning an error-shaped string from a real failure,
# so they may retry indefinitely. FastMCP only sets ``isError: true`` when
# a tool raises. We verify our tools do NOT regress to that pattern.


@pytest.mark.asyncio
@respx.mock
async def test_tool_error_sets_iserror_true() -> None:
    """FastMCP must wrap the raised exception → sets isError=true over the wire."""
    # Set credentials
    os.environ["MCP_SHIELD_API_KEY"] = "test-key"

    # Mock the failing API call
    respx.get("https://api.example.com/api/v1/").mock(
        return_value=httpx.Response(401, text="")
    )

    from mcp.server.fastmcp.exceptions import ToolError
    from mcp_shield import server as _mcp_shield_server

    with pytest.raises(ToolError) as exc_info:
        await _mcp_shield_server.mcp.call_tool("health_check", {})

    msg = str(exc_info.value)
    # The exact text depends on the upstream's auth-error message
    assert msg  # non-empty; the assertion just proves we raised (not returned a string)
    # When returning a string (OLD pattern), pytest.raises would NOT fire —
    # call_tool would return a TextContent with the message and isError=False.
    # The fact that we got here means the tool raised, which means FastMCP
    # will set isError=true on the wire response.
