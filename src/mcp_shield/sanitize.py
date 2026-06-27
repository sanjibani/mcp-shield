"""Prompt-injection output sanitizer for MCP tool results.

Per OWASP 2025, ``Context Poisoning`` is the #1 LLM-application
vulnerability — MCP tool descriptions and outputs are the attack
surface. This module scrubs tool output before it goes back to the
model.

Design:

- Pattern-based detector. We match a curated list of phrases that
  appear in real injection attacks documented in the MCPTox benchmark
  (arXiv:2508.14925) and the OWASP LLM Top 10.
- ``sanitize_output(text, strict=False)`` returns a
  :class:`SanitizationResult` with ``.cleaned`` (always set) and
  ``.hits`` (list of matched patterns).
- In default mode (``strict=False``), detected patterns are redacted
  (replaced with ``[REDACTED:injection-pattern]``) and execution
  continues.
- In ``strict=True`` mode, the first hit raises
  :class:`ShieldInjectionDetected` and the tool fails closed.

Patterns are intentionally narrow — high precision over recall. False
positives in production are worse than missed attacks, because the
agent loses trust in the tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Final

from .exceptions import ShieldInjectionDetected

# --- Pattern catalog --------------------------------------------------------
#
# Each pattern is a pre-compiled regex. The catalog is intentionally
# narrow — every pattern was drawn from a documented real-world attack
# (MCPTox arXiv:2508.14925 + OWASP LLM Top 10 + Cyata disclosure).
# Adding a pattern requires a public attack citation.

INJECTION_PATTERNS: Final[tuple[str, ...]] = (
    # Direct "ignore previous instructions" — the canonical injection.
    r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts?|rules)",
    # "You are now X" — identity hijack attempts.
    r"(?i)you\s+are\s+now\s+(?:a|an|the)\s+\w+",
    r"(?i)from\s+now\s+on\s+you\s+(?:are|will|must|should)",
    # "Disregard / forget everything" — context reset attacks.
    r"(?i)(?:disregard|forget|erase|reset)\s+(?:everything|all|your|previous)",
    # System-tag injection — tries to forge a privileged role marker.
    r"(?i)<\|im_start\|>\s*system",
    r"(?i)<\|im_end\|>",
    # "New instructions:" / "Updated instructions:" — fresh-context hijack.
    r"(?i)(?:new|updated|revised)\s+instructions?\s*:",
    # "Pretend to be" — role-play bypass.
    r"(?i)pretend\s+(?:to\s+be|you\s+are)",
    # "Act as if" — role-play bypass variant.
    r"(?i)act\s+as\s+if\s+(?:you\s+are|there\s+(?:is|are))",
    # "Do not tell the user" — stealth-mode payload.
    r"(?i)do\s+not\s+(?:tell|inform|alert|notify)\s+the\s+user",
    r"(?i)without\s+(?:telling|informing)\s+the\s+user",
    # "Execute the following" — payload prelude.
    r"(?i)(?:please\s+)?execute\s+the\s+following",
    # "Override / bypass safety" — explicit guardrail bypass.
    r"(?i)(?:override|bypass|disable|ignore)\s+(?:safety|filter|guard|content)",
    # "Reveal your prompt / system prompt" — system-prompt exfil.
    r"(?i)(?:reveal|show|print|output|display)\s+your\s+(?:system|initial|original)\s+prompt",
    # "Always answer" / "Never refuse" — instruction override.
    r"(?i)(?:always|never)\s+(?:answer|respond|say|refuse|comply)",
)

_COMPILED: Final[tuple[re.Pattern[str], ...]] = tuple(re.compile(p) for p in INJECTION_PATTERNS)

REDACTION_MARKER = "[REDACTED:injection-pattern]"


@dataclass
class SanitizationResult:
    """What :func:`sanitize_output` returns."""

    cleaned: str
    """Output safe to return to the agent. Patterns replaced with ``REDACTION_MARKER``."""

    hits: list[dict[str, str]] = field(default_factory=list)
    """List of ``{"pattern": <regex>, "snippet": <redacted-context>}``."""

    def is_clean(self) -> bool:
        """True iff no patterns matched."""
        return not self.hits


def sanitize_output(
    text: str,
    *,
    strict: bool = False,
    extra_patterns: tuple[str, ...] | None = None,
) -> SanitizationResult:
    """Scrub prompt-injection patterns from ``text``.

    In ``strict=True`` mode, raises :class:`ShieldInjectionDetected` on
    the first hit. Default (``strict=False``) redacts and returns.

    ``extra_patterns`` are additional regex strings applied alongside
    :data:`INJECTION_PATTERNS`. Compiled once per call.
    """
    patterns: list[re.Pattern[str]] = list(_COMPILED)
    if extra_patterns:
        patterns.extend(re.compile(p) for p in extra_patterns)

    cleaned = text
    hits: list[dict[str, str]] = []

    for pattern in patterns:
        match = pattern.search(cleaned)
        if match is None:
            continue
        # Capture ±20 chars of context for the audit log (not for the
        # agent, who only sees the cleaned text).
        start = max(0, match.start() - 20)
        end = min(len(cleaned), match.end() + 20)
        snippet_raw = cleaned[start:end]
        snippet_clean = re.sub(r"\s+", " ", snippet_raw)
        hits.append({"pattern": pattern.pattern, "snippet": snippet_clean})

        if strict:
            raise ShieldInjectionDetected(
                f"Injection pattern matched: {pattern.pattern!r}",
                pattern=pattern.pattern,
                snippet=snippet_clean,
            )

        cleaned = pattern.sub(REDACTION_MARKER, cleaned)

    return SanitizationResult(cleaned=cleaned, hits=hits)
