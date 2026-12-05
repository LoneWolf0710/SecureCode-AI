"""LLM-generated security-test harnesses (guide §2.4, FR-5).

The model never gets to *assert* a vulnerability: it writes an executable test
that has to prove one inside the sandbox. The harness must pass only when the
exploit actually works, so a plausible-sounding finding that cannot be
reproduced ends up `EXPLOIT_FAILED` rather than `verified`.

Replies are validated hard before they reach Docker (the model is untrusted
input): one JSON object, a real test declaration, and no network usage — the
container has no egress anyway, and failing here produces a much clearer audit
message than a mysterious connection error.
"""
from __future__ import annotations

import logging
import re

from apps.ai_reasoning.client import LLMError, complete, llm_available
from apps.ai_reasoning.validation import AISchemaError, parse_response

logger = logging.getLogger(__name__)

MAX_HARNESS_CHARS = 20_000
MAX_SOURCE_CHARS = 12_000
SOURCE_CONTEXT_LINES = 40

HARNESS_SCHEMA = """\
{
  "harness_code": "complete contents of the test file",
  "rationale": "one sentence explaining what the test proves"
}"""

SYSTEM_PROMPT = f"""\
You are a senior application-security engineer writing an executable
proof-of-concept test for one specific reported vulnerability. Your test is run
inside a throwaway, network-isolated Docker container, so it must be
self-contained and deterministic.

Rules:
1. Respond with a single JSON object matching this schema and nothing else —
   no markdown fences, no commentary:

{HARNESS_SCHEMA}

2. `harness_code` is the complete contents of one test file. It must contain at
   least one test function that fails (non-zero exit) when the vulnerability is
   not exploitable and passes (exit 0) only when the exploit works.
3. Assert the observable consequence of the exploit, not the shape of the code.
   For SQL injection that means the payload returns or modifies rows it should
   not; for command injection that a marker file or command output appears; for
   path traversal that a file outside the intended directory is read.
4. Use only the language standard library and the test runner (pytest or jest).
   Do not install packages, do not use the network, and do not read or write
   outside /sandbox/work and /tmp. The whole run must finish in under 10
   seconds: no sleeps longer than 1 second, no unbounded loops.
5. The target file is mounted read-only at /sandbox/work/<file_path>. Import it
   exactly as described below, and guard against import-time side effects.
6. If the vulnerable entry point cannot be exercised deterministically, still
   emit the closest test you can — a failing harness is an honest result.
"""

PYTHON_IMPORT_RECIPE = """\
import importlib.util

_spec = importlib.util.spec_from_file_location(
    "target_under_test", "/sandbox/work/<file_path>"
)
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)"""

JS_IMPORT_RECIPE = """\
const target = require("/sandbox/work/<file_path>");"""


class HarnessError(ValueError):
    """The model could not produce a usable security-test harness."""


def build_harness_prompt(finding, target_source: str, language: str) -> str:
    """Prompt carrying the finding, its contract, and the surrounding source."""
    recipe = PYTHON_IMPORT_RECIPE if language == "python" else JS_IMPORT_RECIPE
    excerpt = target_source[:MAX_SOURCE_CHARS]
    target_path = finding.file_path
    return (
        f"Vulnerability to prove:\n"
        f"- CWE: {finding.cwe_id}\n"
        f"- Title: {finding.title}\n"
        f"- File: {target_path}, lines {finding.line_start}-{finding.line_end}\n"
        f"- Enclosing symbol: {finding.enclosing_symbol or '(module level)'}\n"
        f"- Explanation: {finding.explanation}\n"
        f"- Exploit hypothesis: {finding.exploit_hypothesis}\n\n"
        f"Target file (mounted read-only at /sandbox/work/{target_path}):\n"
        f"```\n{excerpt}\n```\n\n"
        f"Write the {language} test file. Import the target module like this "
        f"(replace <file_path> with {target_path}):\n"
        f"```\n{recipe}\n```\n\n"
        "Return the JSON object described in the system prompt."
    )


def build_retry_prompt(prompt: str, error: str) -> str:
    return (
        f"{prompt}\n\n"
        f"Your previous reply was rejected: {error}\n"
        "Return a corrected JSON object only — no markdown fences, no prose."
    )


def generate_harness(
    finding, target_source: str, language: str, max_retries: int | None = None
) -> str:
    """Generate + validate one harness. Raises `HarnessError` when it cannot."""
    if not llm_available():
        raise HarnessError(
            "no LLM API key configured (ANTHROPIC_API_KEY/OPENAI_API_KEY)"
        )
    if language not in {"python", "javascript", "typescript"}:
        raise HarnessError(f"no harness generator for language {language!r}")

    from django.conf import settings  # local: honours runtime overrides

    retries = settings.SANDBOX_HARNESS_RETRIES if max_retries is None else max_retries
    prompt = build_harness_prompt(finding, target_source, language)
    last_error = ""

    for attempt in range(retries + 1):
        try:
            reply = complete(
                SYSTEM_PROMPT,
                build_retry_prompt(prompt, last_error) if last_error else prompt,
            )
        except LLMError as exc:
            raise HarnessError(f"harness generation failed: {exc}") from exc

        try:
            payload = parse_response(reply)
            return validate_harness(payload, language)
        except AISchemaError as exc:
            last_error = str(exc)
            logger.info(
                "harness schema violation on attempt %d for %s:%s: %s",
                attempt + 1,
                finding.file_path,
                finding.line_start,
                last_error,
            )

    raise HarnessError(
        f"harness generation failed after {retries + 1} attempt(s): {last_error}"
    )


def validate_harness(payload: dict, language: str) -> str:
    """Extract and sanity-check `harness_code` from a model reply."""
    if not isinstance(payload, dict):
        raise AISchemaError("response JSON must be an object")
    code = payload.get("harness_code")
    if not isinstance(code, str) or not code.strip():
        raise AISchemaError("harness_code must be a non-empty string")
    code = _strip_fences(code).strip()
    if len(code) > MAX_HARNESS_CHARS:
        raise AISchemaError(
            f"harness_code is too long ({len(code)} > {MAX_HARNESS_CHARS} chars)"
        )
    if not _has_test_declaration(code, language):
        raise AISchemaError(
            "harness_code does not declare a test "
            "(expected `def test_*`/`class Test` for python, `test(`/`it(` for javascript)"
        )
    network = _network_usage(code, language)
    if network:
        raise AISchemaError(
            f"harness_code may not use the network ({network}); the sandbox has no egress"
        )
    if language == "python":
        # A syntax error would otherwise cost a container run to discover, and
        # surface as an opaque ERROR verdict instead of a correctable schema error.
        try:
            compile(code, "<harness>", "exec")
        except SyntaxError as exc:
            raise AISchemaError(
                f"harness_code is not valid Python: {exc.msg} (line {exc.lineno})"
            ) from exc
    return code


def _has_test_declaration(code: str, language: str) -> bool:
    if language == "python":
        return bool(
            re.search(r"^\s*def\s+test_\w+\s*\(", code, flags=re.M)
            or re.search(r"^\s*class\s+Test\w*", code, flags=re.M)
        )
    return bool(re.search(r"\b(test|it)\s*\(", code))


def _network_usage(code: str, language: str) -> str:
    """Name the offending import when a harness tries to reach the network."""
    if language == "python":
        patterns = (
            r"^\s*(?:import|from)\s+requests\b",
            r"^\s*(?:import|from)\s+socket\b",
            r"^\s*(?:import|from)\s+urllib\b",
            r"^\s*(?:import|from)\s+http\b",
            r"^\s*(?:import|from)\s+aiohttp\b",
            r"^\s*(?:import|from)\s+ftplib\b",
            r"^\s*(?:import|from)\s+smtplib\b",
        )
    else:
        patterns = (
            r"require\(\s*['\"](?:http|https|net|dns|tls|axios|node-fetch)['\"]\s*\)",
            r"^\s*import\s+.*\bfrom\s+['\"](?:axios|node-fetch)['\"]",
            r"\bfetch\s*\(",
        )
    for pattern in patterns:
        match = re.search(pattern, code, flags=re.M)
        if match:
            return match.group(0).strip()
    return ""


def _strip_fences(text: str) -> str:
    fenced = re.search(r"```(?:python|javascript|js|typescript|ts)?\s*(.*?)```", text, flags=re.S)
    return fenced.group(1) if fenced else text
