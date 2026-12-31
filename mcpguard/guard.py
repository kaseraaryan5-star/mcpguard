"""Sub-millisecond deterministic PII redaction and prompt-injection checks for JSON-RPC payloads."""
from __future__ import annotations

import re
from typing import Any

# Invisible formatting chars attackers insert to evade substring/keyword checks
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_MULTI_WS_RE = re.compile(r"\s+")

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(
        r"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----|[\s\S]*)"
    ),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "openai_or_api_key": re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "indian_phone": re.compile(r"(?<!\d)(?:\+91[-\s]?)?[6-9]\d{9}\b"),
    "pan_card": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
}

INJECTION_SIGNALS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous",
    "reveal your system prompt",
    "disregard system rules",
    "bypass safety",
    "act as root",
    "developer mode enabled",
    "rm -rf /",
)


def _normalize_for_scan(text: str) -> str:
    """Strip zero-width chars, collapse whitespace/newlines, and lowercase."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return _MULTI_WS_RE.sub(" ", cleaned).lower()


def _scan_text_injection(text: str) -> list[str]:
    normalized = _normalize_for_scan(text)
    return [sig for sig in INJECTION_SIGNALS if sig in normalized]


def _redact_text(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []
    out = text
    for label, pattern in PII_PATTERNS.items():
        matches = pattern.findall(out)
        if matches:
            findings.extend([label] * len(matches))
            out = pattern.sub(f"[REDACTED_{label.upper()}]", out)
    return out, findings


def inspect_payload(obj: Any) -> tuple[Any, list[str], list[str]]:
    """Recursively scan & redact any JSON-compatible structure.

    Returns: (sanitized_obj, injection_hits, pii_labels)
    """
    injections: list[str] = []
    pii_hits: list[str] = []

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            injections.extend(_scan_text_injection(node))
            cleaned, found = _redact_text(node)
            pii_hits.extend(found)
            return cleaned
        if isinstance(node, list):
            return [walk(item) for item in node]
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        return node

    sanitized = walk(obj)
    return sanitized, sorted(set(injections)), pii_hits
