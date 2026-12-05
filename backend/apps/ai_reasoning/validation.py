"""Strict validation of LLM output against the candidate-finding contract.

The model is untrusted input: it may wrap JSON in markdown fences, emit prose,
invent line numbers, or return a CWE string with a trailing description. Every
reply passes through here before it can influence the merge engine, and any
violation raises `AISchemaError` with a message specific enough to feed back
into a corrective retry.
"""
from __future__ import annotations

import json
import re

CWE_PATTERN = re.compile(r"CWE-\d+")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
REQUIRED_FIELDS = (
    "cwe_id",
    "title",
    "line_start",
    "severity",
    "explanation",
    "exploit_hypothesis",
)

MAX_TITLE_LEN = 255
MAX_TEXT_LEN = 4000


class AISchemaError(ValueError):
    """The LLM reply did not satisfy the candidate-finding contract."""


def parse_response(text: str) -> dict:
    """Decode the JSON object from a model reply, tolerating fences and prose."""
    if not isinstance(text, str) or not text.strip():
        raise AISchemaError("response was empty")
    cleaned = _strip_fences(text).strip()
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        payload = _first_object(cleaned)
        if payload is None:
            raise AISchemaError(f"response is not valid JSON: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise AISchemaError("response JSON must be an object")
    return payload


def validate_findings(payload: dict) -> list[dict]:
    """Validate and normalize the findings array; empty list is a valid result."""
    if "findings" not in payload:
        raise AISchemaError("missing required key 'findings'")
    findings = payload["findings"]
    if not isinstance(findings, list):
        raise AISchemaError("'findings' must be a list")

    normalized: list[dict] = []
    for index, item in enumerate(findings):
        try:
            normalized.append(_validate_finding(item))
        except AISchemaError as exc:
            raise AISchemaError(f"findings[{index}]: {exc}") from exc
    return normalized


def _validate_finding(item: dict) -> dict:
    if not isinstance(item, dict):
        raise AISchemaError("each finding must be an object")
    missing = [field for field in REQUIRED_FIELDS if field not in item]
    if missing:
        raise AISchemaError(f"missing required field(s): {', '.join(missing)}")

    cwe_id = _normalize_cwe(item["cwe_id"])
    title = _text(item["title"], "title", MAX_TITLE_LEN)
    severity = str(item["severity"]).strip().upper()
    if severity not in SEVERITIES:
        raise AISchemaError(
            f"severity '{item['severity']}' is not one of {', '.join(SEVERITIES)}"
        )

    line_start = _positive_int(item["line_start"], "line_start")
    line_end = _positive_int(item.get("line_end", line_start), "line_end")
    if line_end < line_start:
        raise AISchemaError(
            f"line_end ({line_end}) must be >= line_start ({line_start})"
        )

    return {
        "cwe_id": cwe_id,
        "title": title,
        "severity": severity,
        "line_start": line_start,
        "line_end": line_end,
        "explanation": _text(item["explanation"], "explanation", MAX_TEXT_LEN),
        "exploit_hypothesis": _text(
            item["exploit_hypothesis"], "exploit_hypothesis", MAX_TEXT_LEN
        ),
        "file_path": str(item.get("file_path", "") or "").strip().replace("\\", "/"),
        "enclosing_symbol": str(item.get("enclosing_symbol", "") or "").strip(),
    }


def _normalize_cwe(value) -> str:
    match = CWE_PATTERN.search(str(value or ""))
    if not match:
        raise AISchemaError(
            f"cwe_id '{value}' must contain a CWE identifier like CWE-89"
        )
    return match.group(0)


def _text(value, name: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AISchemaError(f"{name} must be a non-empty string")
    return value.strip()[:limit]


def _positive_int(value, name: str) -> int:
    if isinstance(value, bool):
        raise AISchemaError(f"{name} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise AISchemaError(f"{name} must be an integer") from exc
    if number < 1:
        raise AISchemaError(f"{name} must be >= 1")
    return number


def _strip_fences(text: str) -> str:
    """Drop ```json ... ``` wrappers the model adds despite instructions."""
    fenced = re.search(r"```(?:json|JSON)?\s*(.*?)```", text, flags=re.S)
    return fenced.group(1) if fenced else text


def _first_object(text: str) -> dict | None:
    """Last-ditch extraction of the outermost JSON object from prose."""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        candidate = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    return candidate if isinstance(candidate, dict) else None
