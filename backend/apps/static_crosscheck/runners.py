"""Deterministic static-analysis CLI runners (guide FR-3).

Each runner executes an external tool inside the submission's extracted
workspace and returns the raw JSON payload; normalization happens in
normalize.py. Runners degrade gracefully: if a binary is missing the pipeline
continues with the remaining tools (availability is surfaced to the caller).
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from django.conf import settings

logger = logging.getLogger(__name__)

TIMEOUT = settings.STATIC_ANALYZER_TIMEOUT


def _tool_path(name: str) -> str | None:
    """Resolve a CLI tool on PATH, falling back to the active venv/bundle dir."""
    found = shutil.which(name)
    if found and Path(found).is_file():
        return found
    candidates_dirs = [Path(sys.executable).parent]
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        candidates_dirs.append(Path(meipass))
    res_dir = getattr(settings, "STATIC_RESOURCES_DIR", "")
    if res_dir:
        candidates_dirs.append(Path(res_dir))
    exe_names = (
        (f"{name}.exe", f"{name}.cmd", f"{name}.bat")
        if os.name == "nt"
        else (name,)
    )
    for bin_dir in candidates_dirs:
        for exe_name in exe_names:
            for candidate in (bin_dir / exe_name, bin_dir / "Scripts" / exe_name):
                if candidate.is_file():
                    return str(candidate)
    return None


def _tool_cmd(name: str) -> list[str] | None:
    """Resolve a CLI tool command prefix, supporting frozen desktop bundles."""
    if getattr(sys, "frozen", False) and name in {"bandit", "semgrep"}:
        return [sys.executable, "--internal-tool", name]
    path = _tool_path(name)
    if path is not None:
        return [path]
    return None

# Local semgrep ruleset shipped with the app (offline-friendly; `--config auto`
# requires network access to the Semgrep registry).
SEMGREP_RULES_DIR = Path(__file__).parent / "rules"

# ESLint flat config shipped with the app (security-relevant core rules only).
ESLINT_CONFIG = Path(__file__).parent / "eslint.config.mjs"
# Node-based tooling is not installed with the Python package; allow a project
# local install or bundled desktop resource install as well as a global one.
def _eslint_local_bins() -> list[Path]:
    bins = [Path(settings.BASE_DIR) / ".eslint-tool" / "node_modules" / ".bin"]
    res_dir = getattr(settings, "STATIC_RESOURCES_DIR", "")
    if res_dir:
        bins.append(Path(res_dir) / ".eslint-tool" / "node_modules" / ".bin")
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        bins.append(Path(meipass) / ".eslint-tool" / "node_modules" / ".bin")
    return bins


ESLINT_LOCAL_BIN = _eslint_local_bins()[0]


def _eslint_path() -> str | None:
    """Resolve the ESLint executable (PATH first, then local/bundled tool installs).

    On Windows the npm bin directory ships both a POSIX `eslint` shell script and
    an `eslint.cmd` shim; only the shim is executable there.
    """
    found = shutil.which("eslint")
    if found and Path(found).is_file():
        return found
    names = ("eslint.cmd", "eslint") if os.name == "nt" else ("eslint", "eslint.cmd")
    for bin_dir in _eslint_local_bins():
        for name in names:
            candidate = bin_dir / name
            if candidate.is_file():
                return str(candidate)
    return None


def _node_env() -> dict:
    """ESLint needs `node` on PATH; make sure the Node install is reachable."""
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    node_dir = Path(sys.executable).parent
    extra = [node_dir]
    for eslint_dir in _eslint_local_bins():
        if eslint_dir.exists():
            extra.append(eslint_dir)
    env["PATH"] = os.pathsep.join(
        [str(p) for p in extra] + [env.get("PATH", "")]
    )
    return env


@dataclass
class ToolResult:
    tool: str
    available: bool
    exit_code: int = 0
    raw: dict = field(default_factory=dict)
    error: str = ""


def _safe_workspace_path(file_path: str, workspace: Path) -> str | None:
    """Return a tool-safe relative path only when it resolves inside workspace."""
    root = workspace.resolve()
    target = (root / Path((file_path or "").replace("\\", "/"))).resolve()
    if target == root or root not in target.parents:
        return None
    relative = target.relative_to(root).as_posix()
    # Prevent a valid repository filename from being interpreted as a CLI flag.
    return f"./{relative}" if relative.startswith("-") else relative


def _materialize_workspace(artifacts, workspace: Path) -> None:
    """Write artifact contents to disk while keeping paths inside the workspace."""
    root = workspace.resolve()
    for artifact in artifacts:
        relative = _safe_workspace_path(artifact.file_path, root)
        if relative is None:
            logger.warning("refusing to materialize unsafe artifact path %r", artifact.file_path)
            continue
        target = (root / Path(relative.removeprefix("./"))).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_file():
            try:
                if target.read_text(encoding="utf-8") == artifact.content:
                    continue
            except OSError:
                pass
        target.write_text(artifact.content, encoding="utf-8")


def _run_cmd(cmd: list[str], cwd: Path, node: bool = False) -> tuple[int, str, str]:
    # Windows needs shell=True to execute a .cmd shim (ESLint installs one).
    use_shell = node and os.name == "nt" and cmd[0].lower().endswith(".cmd")
    base_env = _node_env() if node else {**os.environ, "PYTHONIOENCODING": "utf-8"}
    # Keep Semgrep strictly offline (no telemetry or registry version pings).
    base_env.setdefault("SEMGREP_SEND_METRICS", "off")
    base_env.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT,
        env=base_env,
        shell=use_shell,
        creationflags=creationflags,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_bandit(artifacts, workspace: Path) -> ToolResult:
    """Bandit over Python artifacts -> JSON."""
    bandit_cmd = _tool_cmd("bandit")
    if bandit_cmd is None:
        return ToolResult(tool="bandit", available=False, error="bandit binary not found")
    _materialize_workspace(artifacts, workspace)
    py_files = [
        path
        for artifact in artifacts
        if artifact.language == "python"
        if (path := _safe_workspace_path(artifact.file_path, workspace)) is not None
    ]
    if not py_files:
        return ToolResult(tool="bandit", available=True, raw={"results": []})
    cmd = [*bandit_cmd, "-f", "json", "-q", "-r", *py_files]
    try:
        code, out, err = _run_cmd(cmd, workspace)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="bandit", available=True, error="timeout")
    try:
        raw = json.loads(out or "{}")
    except json.JSONDecodeError:
        raw = {}
        code = code or 1
    return ToolResult(tool="bandit", available=True, exit_code=code, raw=raw, error=err.strip()[:500])


def run_semgrep(artifacts, workspace: Path) -> ToolResult:
    """Semgrep over all artifacts using the bundled offline ruleset -> JSON."""
    semgrep_cmd = _tool_cmd("semgrep")
    if semgrep_cmd is None:
        return ToolResult(tool="semgrep", available=False, error="semgrep binary not found")
    _materialize_workspace(artifacts, workspace)
    if not SEMGREP_RULES_DIR.exists():
        return ToolResult(tool="semgrep", available=True, raw={"results": []})
    cmd = [
        *semgrep_cmd, "scan", "--json", "--quiet", "--timeout", "30",
        "--metrics=off",
        "--config", str(SEMGREP_RULES_DIR), ".",
    ]
    try:
        code, out, err = _run_cmd(cmd, workspace)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="semgrep", available=True, error="timeout")
    try:
        raw = json.loads(out or "{}")
    except json.JSONDecodeError:
        raw = {}
        code = code or 1
    return ToolResult(tool="semgrep", available=True, exit_code=code, raw=raw, error=err.strip()[:500])


def run_eslint(artifacts, workspace: Path) -> ToolResult:
    """ESLint over JavaScript/TypeScript artifacts -> JSON (guide FR-3).

    ESLint is a Node tool, so it is located on PATH or in the project-local
    `.eslint-tool/node_modules/.bin` install rather than the Python venv. Missing
    Node/ESLint degrades to `available=False` like every other runner.
    """
    eslint_bin = _eslint_path()
    if eslint_bin is None:
        return ToolResult(tool="eslint", available=False, error="eslint binary not found")
    js_files = [
        path
        for artifact in artifacts
        if artifact.language in {"javascript", "typescript"}
        if (path := _safe_workspace_path(artifact.file_path, workspace)) is not None
    ]
    if not js_files:
        return ToolResult(tool="eslint", available=True, raw=[])
    _materialize_workspace(artifacts, workspace)
    cmd = [
        eslint_bin, "--format", "json", "--no-error-on-unmatched-pattern",
        "--config", str(ESLINT_CONFIG), *js_files,
    ]
    try:
        code, out, err = _run_cmd(cmd, workspace, node=True)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="eslint", available=True, error="timeout")
    try:
        raw = json.loads(out or "[]")
    except json.JSONDecodeError:
        return ToolResult(
            tool="eslint", available=True, exit_code=code or 1, raw=[],
            error=(err or "eslint produced no parseable JSON").strip()[:500],
        )
    # ESLint reports absolute paths; rewriting them here keeps finding paths
    # repo-relative (and comparable with Bandit/Semgrep) without the normalizer
    # having to guess where the workspace was.
    for report in raw:
        report["filePath"] = _relative_to(report.get("filePath", ""), workspace)
    return ToolResult(tool="eslint", available=True, exit_code=code, raw=raw, error=err.strip()[:500])


def _relative_to(path: str, workspace: Path) -> str:
    try:
        return Path(path).resolve().relative_to(Path(workspace).resolve()).as_posix()
    except (ValueError, OSError):
        return path


def run_gosec(artifacts, workspace: Path) -> ToolResult:
    """Not wired: Go is outside the v1 language scope (guide §12)."""
    return ToolResult(
        tool="gosec", available=False, error="gosec targets Go, outside the v1 language scope"
    )


ALL_RUNNERS = {
    "bandit": run_bandit,
    "semgrep": run_semgrep,
    "eslint": run_eslint,
    "gosec": run_gosec,
}


def run_all_static_tools(artifacts, workspace: Path) -> list[ToolResult]:
    """Run every registered runner in parallel (FR-3) and collect results."""
    # Materialize workspace once before parallel runners start to avoid
    # concurrent write sharing violations on Windows.
    _materialize_workspace(artifacts, workspace)
    with ThreadPoolExecutor(max_workers=max(2, len(ALL_RUNNERS))) as pool:
        futures = [
            pool.submit(runner, artifacts, workspace)
            for runner in ALL_RUNNERS.values()
        ]
        results = [f.result() for f in futures]
    for r in results:
        if not r.available:
            logger.warning("static tool %s unavailable: %s", r.tool, r.error)
    return results
