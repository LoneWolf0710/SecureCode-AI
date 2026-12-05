"""Pre-LLM secret redaction preserving exact line numbering (defense-in-depth)."""
from __future__ import annotations

import re

_PRIVATE_KEY_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)([\s\S]*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----)",
    re.MULTILINE,
)

_TOKEN_PATTERNS = [
    # OpenRouter / OpenAI / Anthropic / GitHub / AWS prefixed keys
    re.compile(r"\b(?:sk-or-v1-[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9\-_]{16,}|sk-[A-Za-z0-9\-_]{20,})\b"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"),
    # JWTs
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
]

_ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)(\b[A-Za-z0-9_]*(?:api_?key|secret_?key|secret|access_?token|auth_?token|password|passwd|private_?key)\b\s*[:=]\s*['\"])([^'\"\n]{4,})(['\"])"
)


def _redact_private_key(match: re.Match) -> str:
    header, body, footer = match.group(1), match.group(2), match.group(3)
    line_count = body.count("\n")
    redacted_body = "\n" * max(1, line_count) if "\n" in body else "[REDACTED_KEY]"
    if "\n" in body:
        redacted_body = "\n" + ("[REDACTED_PRIVATE_KEY]\n" * max(0, line_count - 1))
    return f"{header}{redacted_body}{footer}"


def redact_secrets(source: str) -> str:
    """Mask secret tokens and private keys while keeping exact line counts."""
    if not source:
        return source
    masked = _PRIVATE_KEY_RE.sub(_redact_private_key, source)
    for pat in _TOKEN_PATTERNS:
        masked = pat.sub("<REDACTED_SECRET>", masked)
    masked = _ASSIGNMENT_SECRET_RE.sub(r"\1<REDACTED_SECRET>\3", masked)
    return masked
