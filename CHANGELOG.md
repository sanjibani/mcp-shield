# Changelog

All notable changes to this project will be documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-06-27

### Added

- Initial release of mcp-shield (security primitives for MCP servers).
- 5 primitives addressing the 4 bug classes from the Blackwell Systems 2026-06 audit:
  - `shield_tool` decorator + `ShieldedTool` class form (isError-compliance + bundled audit/validate/sanitize/scope)
  - `audit_tool_call` JSONL context manager (stdlib-only, fail-open, secret-redacting)
  - `validate_input` JSON-schema (Draft 7 subset) validator
  - `sanitize_output` prompt-injection scrubber (15 curated patterns from MCPTox + OWASP)
  - `require_scope` OAuth 2.1 scope enforcement
- Standalone MCP server exposing 7 ops tools: `shield_audit_tail`, `shield_audit_summary`,
  `shield_red_team`, `shield_scan_input`, `shield_patterns_list`,
  `shield_sanitize_preview`, `shield_version`.
- 53 tests passing (pytest-asyncio, edge cases).
- Engineering standards: ruff full rule set, mypy --strict, py.typed, GitHub Actions CI.
