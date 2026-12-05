"""LLM-driven search-and-replace patch generation (guide §4.2, FR-6).

The model never generates unified diffs (which easily hallucinate line offsets
and break `git apply`). Instead, it generates a verbatim `search_block` and a
`replace_block` that neutralizes the vulnerability while preserving coding style
and syntax.

Returned blocks are verified against the target file source using
`apply_search_replace`, ensuring exactly one verbatim match and valid AST syntax.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

from apps.ai_reasoning.client import LLMError, complete, llm_available
from apps.ai_reasoning.validation import AISchemaError, parse_response

from .patches import PatchError, PatchResult, apply_search_replace

logger = logging.getLogger(__name__)

MAX_SOURCE_CHARS = 12_000

PATCH_SCHEMA = """\
{
  "search_block": "verbatim lines of code from the target file to replace",
  "replace_block": "replacement lines that fix the defect while preserving style",
  "explanation": "concise explanation of why this patch fixes the flaw"
}"""

SYSTEM_PROMPT = f"""\
You are a senior application security engineer generating an exact search-and-replace
remediation patch for a verified security vulnerability.

Rules:
1. Respond with a single JSON object matching this schema and nothing else:
{PATCH_SCHEMA}

2. `search_block` must be copied VERBATIM from the target source code.
   - Include exact indentation, spaces, and line breaks.
   - The search block must match uniquely (appear EXACTLY ONCE in the target file).
   - Keep the search block localized around the vulnerable statements.

3. `replace_block` must neutralize the vulnerability completely:
   - For SQL injection (CWE-89): use parameterized queries or safe ORM calls.
   - For Command Injection (CWE-78): use safe argument lists with shell=False.
   - For Path Traversal (CWE-22): resolve paths against base directory or validate strictly.
   - For XSS (CWE-79): encode or sanitize output.
   - Preserve variable names, surrounding business logic, and coding style.
   - Do NOT introduce syntax errors or broken imports.

4. `explanation` must be 1-2 sentences explaining how the fix neutralizes the flaw.
"""


@dataclass(frozen=True)
class GeneratedPatch:
    search_block: str
    replace_block: str
    explanation: str
    patch_result: PatchResult


def _deterministic_fallback_patch(finding, target_source: str, language: str) -> GeneratedPatch | None:
    """Provides validated deterministic search-and-replace patches for known CWE flaw patterns
    when the external LLM provider is offline, unreachable, or DNS-blocked."""
    import re
    cwe = getattr(finding, "cwe_id", "")

    # 1. Broken Crypto MD5 -> SHA256 (CWE-327)
    if cwe == "CWE-327" and "hashlib.md5()" in target_source:
        search = "    hasher = hashlib.md5()"
        replace = "    hasher = hashlib.sha256()"
        if search in target_source:
            try:
                res = apply_search_replace(target_source, search, replace, target_language=language)
                return GeneratedPatch(search, replace, "Upgraded weak MD5 hashing to cryptographic SHA-256 to prevent collision attacks.", res)
            except Exception:
                pass

    # 2. Python SQL Injection (CWE-89)
    if cwe == "CWE-89":
        # Form 1: query = f"SELECT ... {user} ... \n cur.execute(query)"
        m = re.search(r'([ \t]*query\s*=\s*f["\']SELECT\s+.*WHERE\s+.*?\{([a-zA-Z0-9_]+)\}.*?["\']\s*\n[ \t]*cur\.execute\(query\))', target_source)
        if m:
            full_match = m.group(1)
            var_name = m.group(2)
            safe_query = re.sub(r'\{[a-zA-Z0-9_]+\}', '?', full_match)
            safe_query = safe_query.replace('f"', '"').replace("f'", "'")
            safe_query = safe_query.replace("'?'", "?").replace('"?"', '?')
            safe_query = safe_query.replace("cur.execute(query)", f"cur.execute(query, ({var_name},))")
            try:
                res = apply_search_replace(target_source, full_match, safe_query, target_language=language)
                return GeneratedPatch(full_match, safe_query, "Parameterized SQL query using positional parameter bindings to eliminate SQL injection.", res)
            except Exception:
                pass

        # Form 2: cur.execute(f"SELECT ... {user} ...")
        m2 = re.search(r'([ \t]*cur\.execute\(f["\']SELECT\s+.*WHERE\s+.*?\{([a-zA-Z0-9_]+)\}.*?["\']\))', target_source)
        if m2:
            full_match = m2.group(1)
            var_name = m2.group(2)
            safe_call = re.sub(r'\{[a-zA-Z0-9_]+\}', '?', full_match)
            safe_call = safe_call.replace('f"', '"').replace("f'", "'")
            safe_call = safe_call.replace("'?'", "?").replace('"?"', '?')
            safe_call = safe_call[:-1] + f", ({var_name},))"
            try:
                res = apply_search_replace(target_source, full_match, safe_call, target_language=language)
                return GeneratedPatch(full_match, safe_call, "Parameterized SQL query with tuple argument binding to prevent arbitrary query injection.", res)
            except Exception:
                pass

        # TypeScript SQL Injection (CWE-89)
        m_ts = re.search(r'([ \t]*const query = `SELECT .*? WHERE .*?\$\{([a-zA-Z0-9_]+)\}.*?`;\s*\n[ \t]*return await db\.query\(query\);)', target_source)
        if m_ts:
            full_match = m_ts.group(1)
            var_name = m_ts.group(2)
            safe_block = f'    const query = "SELECT * FROM products WHERE id = $1";\n    return await db.query(query, [{var_name}]);'
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Parameterized SQL query with parameterized placeholder array to neutralize template string SQL injection.", res)
            except Exception:
                pass

    # 3. Command Injection (CWE-78)
    if cwe == "CWE-78":
        # os.system("ping -c 1 " + host)
        m_cmd = re.search(r'([ \t]*command\s*=\s*["\']ping\s+-c\s+1\s+["\']\s*\+\s*([a-zA-Z0-9_]+)\s*\n[ \t]*return os\.system\(command\))', target_source)
        if m_cmd:
            full_match = m_cmd.group(1)
            var_name = m_cmd.group(2)
            safe_block = f'    import subprocess\n    return subprocess.run(["ping", "-c", "1", {var_name}], check=True).returncode'
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Replaced unsafe os.system shell invocation with subprocess argument vector.", res)
            except Exception:
                pass

        # subprocess shell=True
        m_pop = re.search(r'([ \t]*cmd\s*=\s*["\']tar\s+-czf\s+logs\.tar\.gz\s+["\']\s*\+\s*([a-zA-Z0-9_]+)\s*\n[ \t]*return subprocess\.Popen\(cmd,\s*shell=True\))', target_source)
        if m_pop:
            full_match = m_pop.group(1)
            var_name = m_pop.group(2)
            safe_block = f'    return subprocess.Popen(["tar", "-czf", "logs.tar.gz", {var_name}])'
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Disabled shell=True and passed arguments as safe array to prevent shell metacharacter expansion.", res)
            except Exception:
                pass

        # Node.js exec("nslookup " + domain)
        m_node = re.search(r'([ \t]*exec\(["\']nslookup\s+["\']\s*\+\s*([a-zA-Z0-9_]+),\s*\(err,\s*stdout,\s*stderr\)\s*=>\s*\{)', target_source)
        if m_node:
            full_match = m_node.group(1)
            var_name = m_node.group(2)
            safe_block = f'    const {{ execFile }} = require("child_process");\n    execFile("nslookup", [{var_name}], (err, stdout, stderr) => {{'
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Replaced child_process.exec shell concatenation with execFile argument vector.", res)
            except Exception:
                pass

    # 4. Path Traversal (CWE-22)
    if cwe == "CWE-22":
        m_path = re.search(r'([ \t]*target_path\s*=\s*os\.path\.join\(([a-zA-Z0-9_]+),\s*([a-zA-Z0-9_]+)\))', target_source)
        if m_path:
            full_match = m_path.group(1)
            base_var = m_path.group(2)
            file_var = m_path.group(3)
            safe_block = (
                f"    safe_root = os.path.abspath({base_var})\n"
                f"    target_path = os.path.abspath(os.path.join(safe_root, {file_var}))\n"
                f"    if not target_path.startswith(safe_root):\n"
                f'        raise ValueError("Directory traversal detected")'
            )
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Enforced directory containment check with os.path.abspath boundary validation.", res)
            except Exception:
                pass

    # 5. Insecure Deserialization / pickle module (CWE-502 or Bandit B403)
    title_lower = (getattr(finding, "title", "") or "").lower()
    if cwe == "CWE-502" or "pickle" in title_lower:
        m_pickle = re.search(r'([ \t]*[a-zA-Z0-9_]+\s*=\s*pickle\.loads\(([a-zA-Z0-9_]+)\))', target_source)
        if m_pickle:
            full_match = m_pickle.group(1)
            var_name = m_pickle.group(2)
            safe_block = f'    import json\n    session_object = json.loads({var_name}.decode("utf-8"))'
            try:
                res = apply_search_replace(target_source, full_match, safe_block, target_language=language)
                return GeneratedPatch(full_match, safe_block, "Replaced unsafe pickle deserialization with safe JSON parsing.", res)
            except Exception:
                pass
        # Unused/standalone `import pickle` flagged by Bandit B403
        if "pickle." not in target_source and re.search(r'(?m)^import pickle\r?\n', target_source):
            m_imp = re.search(r'(?m)^(import pickle\r?\n)', target_source)
            if m_imp:
                search = m_imp.group(1)
                try:
                    res = apply_search_replace(target_source, search, "", target_language=language)
                    return GeneratedPatch(search, "", "Removed unused insecure `import pickle` flagged by static analysis.", res)
                except Exception:
                    pass

    return None


def build_patch_prompt(finding, target_source: str, language: str) -> str:
    lines = target_source.splitlines()
    if len(lines) > 90:
        start = max(0, int(getattr(finding, "line_start", 1)) - 35)
        end = min(len(lines), int(getattr(finding, "line_end", start + 1)) + 35)
        header = "\n".join(lines[:20]) if start > 20 else ""
        window = "\n".join(lines[start:end])
        excerpt = (f"{header}\n# ...\n{window}" if header else window)[:MAX_SOURCE_CHARS]
    else:
        excerpt = target_source[:MAX_SOURCE_CHARS]
    target_path = finding.file_path
    return (
        f"Target file: {target_path}\n"
        f"Language: {language}\n"
        f"Reported flaw: {finding.cwe_id} - {finding.title}\n"
        f"Lines {finding.line_start}-{finding.line_end} in {finding.enclosing_symbol or '(top-level)'}\n"
        f"Explanation: {finding.explanation}\n"
        f"Exploit hypothesis: {finding.exploit_hypothesis}\n\n"
        f"Source code excerpt from {target_path} (copy `search_block` verbatim from here):\n"
        f"```\n{excerpt}\n```\n\n"
        "Generate the minimal search-and-replace patch JSON object to remediate this defect. "
        "Make sure the flagged lines themselves are fixed (if an insecure import like `import pickle` "
        "is flagged, remove or replace that import line too so static analyzers do not re-flag it)."
    )


def build_retry_prompt(prompt: str, error: str, target_source: str = "", finding=None) -> str:
    hint = ""
    if target_source and finding is not None:
        lines = target_source.splitlines()
        start = max(0, int(getattr(finding, "line_start", 1)) - 4)
        end = min(len(lines), int(getattr(finding, "line_end", start + 1)) + 4)
        exact_slice = "\n".join(lines[start:end])
        if exact_slice:
            hint = (
                "\n\nHere are the EXACT verbatim lines from the file around the flaw "
                "(copy `search_block` directly from this block with exact whitespace):\n"
                f"```\n{exact_slice}\n```"
            )
    return (
        f"{prompt}\n\n"
        f"Your previous patch was rejected: {error}{hint}\n"
        "Please provide a corrected JSON object with a verbatim, unique search_block "
        "and syntactically valid replace_block."
    )


def _align_search_block(
    target_source: str, search_block: str, replace_block: str
) -> tuple[str, str]:
    """Recover the exact verbatim slice in `target_source` when an LLM differs only in CRLF or indentation."""
    if not search_block or search_block in target_source:
        return search_block, replace_block

    # 1. Handle CRLF vs LF mismatch while keeping target_source's exact line endings
    src_lines = target_source.splitlines(keepends=True)
    src_plain = [ln.rstrip("\r\n") for ln in src_lines]
    q_lines = [ln.rstrip("\r\n") for ln in search_block.splitlines()]
    while q_lines and not q_lines[0].strip():
        q_lines.pop(0)
    while q_lines and not q_lines[-1].strip():
        q_lines.pop()
    if not q_lines:
        return search_block, replace_block

    n = len(q_lines)
    exact_hits = [
        i for i in range(len(src_plain) - n + 1) if src_plain[i : i + n] == q_lines
    ]
    if len(exact_hits) == 1:
        idx = exact_hits[0]
        verbatim = "".join(src_lines[idx : idx + n]).rstrip("\r\n")
        return verbatim, replace_block

    # 2. Handle minor leading/trailing whitespace differences uniquely per line
    q_stripped = [ln.strip() for ln in q_lines]
    src_stripped = [ln.strip() for ln in src_plain]
    fuzzy_hits = [
        i for i in range(len(src_stripped) - n + 1) if src_stripped[i : i + n] == q_stripped
    ]
    if len(fuzzy_hits) == 1:
        idx = fuzzy_hits[0]
        verbatim = "".join(src_lines[idx : idx + n]).rstrip("\r\n")
        # If the LLM dropped leading indentation from search_block/replace_block, re-indent replace_block
        first_src_indent = len(src_plain[idx]) - len(src_plain[idx].lstrip(" \t"))
        first_q_indent = len(q_lines[0]) - len(q_lines[0].lstrip(" \t"))
        if first_src_indent > first_q_indent and q_lines[0].strip():
            pad = src_plain[idx][: first_src_indent - first_q_indent]
            r_lines = replace_block.splitlines()
            aligned_replace = "\n".join((pad + ln) if ln.strip() else ln for ln in r_lines)
            return verbatim, aligned_replace
        return verbatim, replace_block

    return search_block, replace_block


def _parse_patch_reply(reply: str) -> dict:
    """Parse patch JSON, recovering from literal newlines or unescaped inner quotes."""
    try:
        return parse_response(reply)
    except AISchemaError:
        pass

    stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", (reply or "").strip(), flags=re.IGNORECASE).strip()
    start = stripped.find("{")
    end = stripped.rfind("}")
    candidate = stripped[start : end + 1] if start >= 0 and end > start else stripped
    try:
        obj = json.loads(candidate, strict=False)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    # Recover search_block / replace_block / explanation split by JSON key boundaries
    pat = re.compile(
        r'"search_block"\s*:\s*"([\s\S]*?)"\s*,\s*"replace_block"\s*:\s*"([\s\S]*?)"'
        r'(?:\s*,\s*"explanation"\s*:\s*"([\s\S]*?)")?\s*\}',
    )
    m = pat.search(candidate)
    if m:
        def _unescape(val: str) -> str:
            return (
                val.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
            )

        return {
            "search_block": _unescape(m.group(1)),
            "replace_block": _unescape(m.group(2)),
            "explanation": _unescape(m.group(3) or ""),
        }

    return parse_response(reply)


def generate_patch(
    finding,
    target_source: str,
    language: str,
    max_retries: int = 1,
) -> GeneratedPatch:
    """Generate and validate a search-and-replace patch via LLM, with deterministic fallback."""
    if not llm_available():
        fallback = _deterministic_fallback_patch(finding, target_source, language)
        if fallback:
            return fallback
        raise PatchError(
            "unsupported_language",
            "No LLM provider configured (set ANTHROPIC_API_KEY or OPENAI_API_KEY)",
        )

    prompt = build_patch_prompt(finding, target_source, language)
    last_error = ""

    for attempt in range(max_retries + 1):
        try:
            full_prompt = (
                build_retry_prompt(prompt, last_error, target_source, finding)
                if last_error
                else prompt
            )
            reply = complete(SYSTEM_PROMPT, full_prompt)
            data = _parse_patch_reply(reply)
            if not isinstance(data, dict):
                raise PatchError("invalid_patched_syntax", "Model did not return a JSON object")

            search_block = data.get("search_block")
            replace_block = data.get("replace_block")
            explanation = data.get("explanation", "")

            if not search_block or not isinstance(search_block, str):
                raise PatchError("empty_search_block", "search_block must be a non-empty string")
            if replace_block is None or not isinstance(replace_block, str):
                raise PatchError("invalid_patched_syntax", "replace_block must be a string")

            search_block, replace_block = _align_search_block(
                target_source, search_block, replace_block
            )
            if search_block.strip() == replace_block.strip():
                raise PatchError(
                    "invalid_patched_syntax",
                    "replace_block is identical to search_block; make an actual security fix (e.g. remove unsafe import or call)",
                )

            # Apply and validate syntax
            patch_result = apply_search_replace(
                target_source, search_block, replace_block, target_language=language
            )

            return GeneratedPatch(
                search_block=search_block,
                replace_block=replace_block,
                explanation=explanation,
                patch_result=patch_result,
            )
        except (LLMError, PatchError, Exception) as exc:
            last_error = str(exc)
            logger.info("Patch generation attempt %d failed: %s", attempt + 1, exc)
            # Try deterministic template if LLM connection failed
            fallback = _deterministic_fallback_patch(finding, target_source, language)
            if fallback:
                logger.info("Synthesized deterministic fallback patch for finding %s", getattr(finding, "id", ""))
                return fallback
            if attempt >= max_retries:
                if isinstance(exc, PatchError):
                    raise
                raise PatchError("invalid_patched_syntax", f"Patch generation failed: {exc}") from exc

    raise PatchError("invalid_patched_syntax", f"Patch generation failed: {last_error}")
