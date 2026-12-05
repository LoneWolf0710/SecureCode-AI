"""Submission ingestion: raw snippet, uploaded file/zip, or git repo clone (FR-1).

All ingestion paths converge on Artifact rows (one per source file) so the
downstream pipeline (static cross-check, AI reasoning) is source-agnostic.
"""
from __future__ import annotations

import io
import logging
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

from django.conf import settings

from .models import Artifact, Language, Submission, Symbol
from .parsing import IGNORED_DIRS, detect_language, parse_file

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = settings.SUBMISSION_MAX_FILE_BYTES
MAX_FILES = settings.SUBMISSION_MAX_FILES


class IngestionError(Exception):
    """User-facing ingestion failure (bad zip, clone timeout, empty payload...)."""


def _safe_relative_path(rel_path: str) -> str:
    """Normalize a submitted filename and reject paths outside its workspace."""
    normalized = (rel_path or "").replace("\\", "/")
    posix_path = PurePosixPath(normalized)
    windows_path = PureWindowsPath(normalized)
    if (
        not normalized
        or "\x00" in normalized
        or posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or ".." in posix_path.parts
    ):
        raise IngestionError(f"Unsafe source path: {rel_path!r}")
    safe_path = posix_path.as_posix()
    if safe_path in {"", "."}:
        raise IngestionError(f"Unsafe source path: {rel_path!r}")
    return safe_path


def _store_file(submission: Submission, rel_path: str, content: str) -> Artifact | None:
    rel_path = _safe_relative_path(rel_path)
    language = detect_language(rel_path)
    if language == "unknown":
        return None  # skip non-source files (images, lockfiles, markdown, ...)
    if len(content.encode("utf-8", errors="ignore")) > MAX_FILE_BYTES:
        logger.info("skipping oversized file %s (%d bytes)", rel_path, len(content))
        return None
    parsed = parse_file(language, content)
    artifact, _ = Artifact.objects.update_or_create(
        submission=submission,
        file_path=rel_path,
        defaults={
            "content": content,
            "language": language,
            "size_bytes": len(content.encode("utf-8", errors="ignore")),
            "parse_ok": parsed.parse_ok,
            "symbol_count": len(parsed.symbols),
        },
    )
    artifact.symbols.all().delete()
    artifact.symbols.bulk_create(
        [
            Symbol(
                artifact=artifact,
                name=s.name,
                kind=s.kind,
                start_line=s.start_line,
                end_line=s.end_line,
            )
            for s in parsed.symbols
        ]
    )
    return artifact


def ingest_snippet(submission: Submission, code: str, filename: str | None = None) -> int:
    """Store a single raw code snippet as one artifact."""
    if not code or not code.strip():
        raise IngestionError("Snippet is empty.")
    name = filename or f"snippet.{_default_extension(submission.language)}"
    stored = _store_file(submission, name, code)
    if stored is None:
        raise IngestionError("Snippet language is not supported (python/js/ts/java).")
    return 1


def ingest_upload(submission: Submission, files: list) -> int:
    """Store uploaded file(s); zips are extracted with zip-slip protection."""
    stored = 0
    for upload in files:
        raw = upload.read()
        if len(raw) > MAX_FILE_BYTES * 4:
            raise IngestionError(f"{upload.name}: archive too large.")
        if zipfile.is_zipfile(io.BytesIO(raw)):
            stored += _ingest_zip(submission, raw)
        else:
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                logger.info("skipping non-UTF8 upload %s", upload.name)
                continue
            upload_name = upload.name.replace("\\", "/")
            if _store_file(submission, upload_name, content):
                stored += 1
    if stored == 0:
        raise IngestionError("No supported source files found in upload.")
    return stored


def _ingest_zip(submission: Submission, raw: bytes) -> int:
    stored = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # zip-slip protection
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                logger.warning("blocking unsafe zip path %s", info.filename)
                continue
            parts = [p for p in name.split("/") if p not in IGNORED_DIRS]
            if not parts:
                continue
            try:
                rel_path = _safe_relative_path("/".join(parts))
            except IngestionError:
                logger.warning("blocking unsafe zip path %s", info.filename)
                continue
            if detect_language(rel_path) == "unknown":
                continue
            if info.file_size > MAX_FILE_BYTES:
                continue
            try:
                content = zf.read(info).decode("utf-8", errors="replace")
            except Exception:
                continue
            if _store_file(submission, rel_path, content):
                stored += 1
            if stored >= MAX_FILES:
                break
    return stored


def ingest_repo(submission: Submission, repo_url: str) -> int:
    """Shallow-clone a public git repo and ingest supported source files."""
    timeout = settings.REPO_CLONE_TIMEOUT
    tmpdir = Path(tempfile.mkdtemp(prefix="securecode_repo_"))
    try:
        result = subprocess.run(
            [
                "git", "clone", "--depth", "1", "--quiet",
                "--config", "core.sparseCheckout=false",
                "--", repo_url, str(tmpdir / "repo"),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            raise IngestionError(f"git clone failed: {result.stderr.strip()[:300]}")
        repo_root = tmpdir / "repo"
        stored = 0
        for path in sorted(repo_root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_root).as_posix()
            if any(part in IGNORED_DIRS for part in rel.split("/")):
                continue
            if detect_language(rel) == "unknown":
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _store_file(submission, rel, content):
                stored += 1
            if stored >= MAX_FILES:
                logger.warning("repo hit MAX_FILES cap (%d); remaining files skipped", MAX_FILES)
                break
        if stored == 0:
            raise IngestionError("Repository contains no supported source files.")
        return stored
    except subprocess.TimeoutExpired as exc:
        raise IngestionError(f"git clone timed out after {timeout}s") from exc
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def ingest_local_folder(submission: Submission, folder_path: str) -> int:
    """Ingest supported source files directly from a local directory on disk."""
    raw = (folder_path or "").strip()
    if not raw:
        raise IngestionError("Local folder path is empty.")
    root = Path(raw).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise IngestionError(f"Local folder does not exist or is not a directory: {raw}")

    stored = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in IGNORED_DIRS for part in rel.split("/")):
            continue
        if detect_language(rel) == "unknown":
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _store_file(submission, rel, content):
            stored += 1
        if stored >= MAX_FILES:
            logger.warning("local folder hit MAX_FILES cap (%d); remaining files skipped", MAX_FILES)
            break

    if stored == 0:
        raise IngestionError("Selected folder contains no supported source files.")
    return stored


def _default_extension(language: str) -> str:
    return {
        Language.PYTHON: "py",
        Language.JAVASCRIPT: "js",
        Language.TYPESCRIPT: "ts",
        Language.JAVA: "java",
    }.get(language, "py")
