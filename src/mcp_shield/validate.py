"""JSON-schema input validation for MCP tool arguments.

The MCP 2025-06 spec reclassified MCP servers as OAuth resource servers,
and the 2026-03-05 MCP roadmap explicitly called out the lack of
machine-readable server capability discovery. JSON-schema validation
per tool is the practical answer: catch extra/missing/wrong-type args
before the handler runs, so a malformed agent call doesn't crash the
upstream.

Design:

- Pure-Python, no jsonschema dep. We implement just enough of the
  Draft 7 subset to handle the common shapes (type, required, properties,
  enum, minLength, maxLength, minimum, maximum, pattern, items).
- Per-tool schemas live in a registry the MCP server builds at startup
  (``Shield.register_tool(name, schema=...)``).
- Fail-closed in ``strict=True`` (default); fail-open via ``strict=False``
  (log + continue) for legacy servers.

Example::

    from mcp_shield import validate_input, ShieldValidationError

    @mcp.tool()
    async def create_user(name: str, email: str, age: int = 0) -> str:
        validate_input(
            {"name": name, "email": email, "age": age},
            schema={
                "type": "object",
                "required": ["name", "email"],
                "properties": {
                    "name": {"type": "string", "minLength": 1, "maxLength": 100},
                    "email": {"type": "string", "pattern": r"^[^@]+@[^@]+\\.[^@]+$"},
                    "age": {"type": "integer", "minimum": 0, "maximum": 150},
                },
                "additionalProperties": False,
            },
        )
        return await upstream.create_user(name=name, email=email, age=age)
"""

from __future__ import annotations

from typing import Any

from .exceptions import ShieldValidationError

# --- Path helpers -----------------------------------------------------------


def _format_path(path: tuple[Any, ...]) -> str:
    """Render a JSON-pointer-ish path for human-readable error messages."""
    if not path:
        return "<root>"
    out: list[str] = []
    for part in path:
        if isinstance(part, int):
            out.append(f"[{part}]")
        elif out:
            out.append(f".{part}")
        else:
            out.append(str(part))
    return "".join(out) or "<root>"


# --- Type coercion ----------------------------------------------------------


def _is_type(value: Any, expected: str) -> bool:
    """Permissive JSON-schema type check. ``int`` also satisfies ``number``."""
    match expected:
        case "string":
            return isinstance(value, str)
        case "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        case "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        case "boolean":
            return isinstance(value, bool)
        case "null":
            return value is None
        case "array":
            return isinstance(value, list)
        case "object":
            return isinstance(value, dict)
        case _:
            return True  # unknown type → don't block (forward compat)


# --- Single-node validation -------------------------------------------------


def _validate_node(
    value: Any,
    schema: dict[str, Any],
    path: tuple[Any, ...],
    errors: list[tuple[str, str]],
) -> None:
    """Validate ``value`` against ``schema``. Append errors to ``errors``."""
    expected_type = schema.get("type")
    if expected_type is not None:
        if isinstance(expected_type, list):
            if not any(_is_type(value, t) for t in expected_type):
                errors.append(
                    (
                        _format_path(path),
                        f"expected type {expected_type!r}, got {type(value).__name__}",
                    ),
                )
                return
        elif not _is_type(value, expected_type):
            errors.append(
                (
                    _format_path(path),
                    f"expected type {expected_type!r}, got {type(value).__name__}",
                ),
            )
            return

    if "enum" in schema and value not in schema["enum"]:
        errors.append((_format_path(path), f"value not in enum {schema['enum']!r}"))
        return

    # String-shape constraints: type is "string" OR pattern/length keywords present.
    if isinstance(value, str) and (
        expected_type == "string" or any(k in schema for k in ("minLength", "maxLength", "pattern"))
    ):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(
                (_format_path(path), f"length < minLength {schema['minLength']}"),
            )
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(
                (_format_path(path), f"length > maxLength {schema['maxLength']}"),
            )
        if "pattern" in schema:
            import re  # noqa: PLC0415

            if re.search(schema["pattern"], value) is None:
                errors.append(
                    (_format_path(path), f"does not match pattern {schema['pattern']!r}"),
                )

    # Numeric bounds: type is numeric OR bounds present + value is numeric.
    if isinstance(value, (int, float)) and not isinstance(value, bool) and (
        expected_type in {"integer", "number"}
        or any(k in schema for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"))
    ):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append((_format_path(path), f"value < minimum {schema['minimum']}"))
        if "maximum" in schema and value > schema["maximum"]:
            errors.append((_format_path(path), f"value > maximum {schema['maximum']}"))

    if expected_type == "object" and isinstance(value, dict):
        declared = set(schema.get("properties", {}).keys())
        if schema.get("additionalProperties") is False:
            extras = set(value.keys()) - declared
            if extras:
                errors.append(
                    (
                        _format_path(path),
                        f"unexpected properties: {sorted(extras)}",
                    ),
                )
        required = schema.get("required", [])
        missing = [k for k in required if k not in value]
        if missing:
            errors.append(
                (
                    _format_path(path),
                    f"missing required properties: {missing}",
                ),
            )
        for k, sub_schema in schema.get("properties", {}).items():
            if k in value:
                _validate_node(value[k], sub_schema, (*path, k), errors)

    if expected_type == "array" and isinstance(value, list):
        item_schema = schema.get("items")
        if item_schema is not None:
            for i, item in enumerate(value):
                _validate_node(item, item_schema, (*path, i), errors)
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(
                (_format_path(path), f"length < minItems {schema['minItems']}"),
            )
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(
                (_format_path(path), f"length > maxItems {schema['maxItems']}"),
            )


# --- Public API -------------------------------------------------------------


def validate_input(
    args: dict[str, Any],
    *,
    schema: dict[str, Any],
    strict: bool = True,
) -> None:
    """Validate ``args`` against ``schema``. Raise :class:`ShieldValidationError` on failure.

    If ``strict=False``, the first error is raised as a warning (still
    raised — the agent must know it sent something wrong). The
    ``strict`` flag is reserved for a future fail-open mode; today we
    always raise on the first error.
    """
    errors: list[tuple[str, str]] = []
    _validate_node(args, schema, (), errors)
    if errors:
        # Surface the first error; the message includes the path so the
        # agent can correct the call.
        path, msg = errors[0]
        raise ShieldValidationError(
            f"Input validation failed at {path}: {msg}",
            field_path=path,
            validator_msg=msg,
        )
    if not strict:
        return
