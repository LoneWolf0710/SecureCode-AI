"""Isolated Docker execution for security-test harnesses (guide §2.4).

Every harness runs in a throwaway container with:

* no network egress (`network_disabled=True` -> `--network none`);
* a memory cap with swap disabled, so a memory-exhaustion payload is OOMKilled
  by the kernel instead of touching the host;
* a CPU quota, dropped capabilities, `no-new-privileges`, a PID cap and a small
  tmpfs for scratch files;
* the submission workspace bind-mounted **read-only** at `/sandbox/work`, so a
  harness cannot rewrite the code it is judging;
* a hard wall-clock timeout enforced by `container.wait(timeout=...)`.

The Docker SDK is imported lazily. A machine without Docker (the current dev
host) must still be able to import this module, run the test suite, and run the
pipeline — the sandbox stage then degrades to `sandbox_skipped`.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path

import requests
from django.conf import settings

logger = logging.getLogger(__name__)

CONTAINER_WORKDIR = "/sandbox/work"
MAX_LOG_CHARS = 100_000
# Harness file name per language; written into the mounted workspace.
HARNESS_FILENAMES = {
    "python": "test_vulnerability.py",
    "javascript": "test_vulnerability.test.js",
    "typescript": "test_vulnerability.test.ts",
}
# Languages with a runner image in v1 (Phase 3: Python + JS + TS; Java deferred).
SUPPORTED_SANDBOX_LANGUAGES = tuple(HARNESS_FILENAMES)


class SandboxUnavailable(RuntimeError):
    """Raised when the sandbox cannot be used at all (SDK, daemon, image)."""


@dataclass(frozen=True)
class SandboxSpec:
    """Everything needed to execute one harness; fully resolved from settings."""

    language: str
    image: str
    command: tuple[str, ...]
    timeout_seconds: int
    memory_limit: str
    cpus: str
    harness_filename: str


@dataclass
class SandboxExecution:
    """Outcome of one container run, before it is mapped to a verdict."""

    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    timed_out: bool = False
    oom_killed: bool = False
    error: str = ""

    @property
    def started(self) -> bool:
        """True when the container actually ran (as opposed to failing to start)."""
        return not self.error and (self.exit_code is not None or self.timed_out)


def _runner_image(language: str) -> str:
    if language == "python":
        return settings.SANDBOX_IMAGE_PYTHON
    if language in {"javascript", "typescript"}:
        return settings.SANDBOX_IMAGE_NODE
    return ""


def _command(language: str, filename: str) -> tuple[str, ...]:
    path = f"{CONTAINER_WORKDIR}/{filename}"
    if language == "python":
        # -p no:cacheprovider keeps pytest off the read-only bind mount.
        return ("pytest", "-q", "--no-header", "-p", "no:cacheprovider", path)
    return (
        "npx",
        "jest",
        "--runTestsByPath",
        path,
        "--forceExit",
        "--silent",
        "--ci",
    )


def spec_for_language(language: str) -> SandboxSpec | None:
    """Runner spec for a language, or None when v1 has no image for it."""
    language = (language or "").lower()
    if language not in SUPPORTED_SANDBOX_LANGUAGES:
        return None
    image = _runner_image(language)
    if not image:
        return None
    filename = HARNESS_FILENAMES[language]
    return SandboxSpec(
        language=language,
        image=image,
        command=_command(language, filename),
        timeout_seconds=int(settings.SANDBOX_TIMEOUT_SECONDS),
        memory_limit=settings.SANDBOX_MEMORY,
        cpus=str(settings.SANDBOX_CPUS),
        harness_filename=filename,
    )


def container_kwargs(spec: SandboxSpec, host_dir: Path) -> dict:
    """Keyword arguments for `client.containers.run`.

    Kept as a pure function so the isolation settings can be asserted without
    a Docker daemon.
    """
    try:
        nano_cpus = int(float(spec.cpus) * 1_000_000_000)
    except (TypeError, ValueError):
        nano_cpus = 1_000_000_000
    return {
        "image": spec.image,
        "command": list(spec.command),
        "working_dir": CONTAINER_WORKDIR,
        "volumes": {str(host_dir): {"bind": CONTAINER_WORKDIR, "mode": "ro"}},
        "environment": {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "HOME": "/tmp",
            "CI": "1",
        },
        # --network none
        "network_disabled": True,
        "mem_limit": spec.memory_limit,
        # Equal swap limit disables swap: exhaustion becomes OOMKilled.
        "memswap_limit": spec.memory_limit,
        "nano_cpus": nano_cpus,
        "pids_limit": 128,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "tmpfs": {"/tmp": "rw,noexec,nosuid,size=64m"},
        "init": True,
        "detach": True,
        "tty": False,
        "auto_remove": False,
        "labels": {"securecode.sandbox": "1", "securecode.language": spec.language},
    }


def _describe_unavailable(exc: Exception) -> str:
    if isinstance(exc, ImportError):
        return "Docker SDK not installed (pip install 'docker>=7.0')"
    name = type(exc).__name__
    if name in {"DockerException", "APIError", "ConnectionError"} or isinstance(
        exc, requests.RequestException
    ):
        return f"Docker daemon unreachable: {exc}"
    return f"Sandbox unavailable: {exc}"


def _execution_error(exc: Exception) -> str:
    """Human-readable error for a container that never started."""
    name = type(exc).__name__
    if name == "ImageNotFound":
        return (
            f"Sandbox image not built: {exc}. Build it with "
            "`docker compose --profile sandbox build`."
        )
    if name == "APIError":
        return f"Docker API error: {exc}"
    return f"{name}: {exc}"


def _decode(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def _truncate(text: str, limit: int = MAX_LOG_CHARS) -> str:
    return text[:limit]


class DockerSandboxExecutor:
    """Thin seam over the Docker SDK so tests can inject a fake client."""

    def __init__(self, client=None):
        self._client = client

    def _get_client(self):
        if self._client is not None:
            return self._client
        import docker  # local import: optional dependency on dev hosts

        return docker.from_env()

    def available(self) -> tuple[bool, str]:
        """(usable, reason). A missing SDK or dead daemon is a normal state."""
        try:
            client = self._get_client()
            client.ping()
            return True, ""
        except Exception as exc:  # ImportError, DockerException, requests errors
            return False, _describe_unavailable(exc)

    def image_present(self, image: str) -> tuple[bool, str]:
        """(present, reason) for one runner image, with an actionable hint."""
        try:
            self._get_client().images.get(image)
            return True, ""
        except Exception as exc:
            return False, (
                f"runner image {image!r} is not available ({exc}); build it with "
                "`docker compose --profile sandbox build`"
            )

    def execute(self, spec: SandboxSpec, host_dir: Path) -> SandboxExecution:
        """Run one harness; never raises for sandbox-side failures."""
        started = time.monotonic()
        container = None
        try:
            client = self._get_client()
            container = client.containers.run(**container_kwargs(spec, host_dir))
        except Exception as exc:
            logger.warning("sandbox container failed to start: %s", exc)
            return SandboxExecution(
                duration_ms=int((time.monotonic() - started) * 1000),
                error=_execution_error(exc),
            )

        try:
            try:
                wait_result = container.wait(timeout=spec.timeout_seconds)
            except (requests.exceptions.ReadTimeout, TimeoutError):
                _kill(container)
                return SandboxExecution(
                    duration_ms=int((time.monotonic() - started) * 1000),
                    stdout=_truncate(_read_logs(container, stderr=False)),
                    stderr=_truncate(_read_logs(container, stderr=True)),
                    timed_out=True,
                    error=f"execution exceeded {spec.timeout_seconds}s",
                )

            exit_code = int((wait_result or {}).get("StatusCode", 1))
            oom_killed = _oom_killed(container)
            stdout = _truncate(_read_logs(container, stderr=False))
            stderr = _truncate(_read_logs(container, stderr=True))
            return SandboxExecution(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=int((time.monotonic() - started) * 1000),
                oom_killed=oom_killed,
            )
        except Exception as exc:  # logs/inspect failures must not crash the scan
            logger.warning("sandbox execution failed: %s", exc)
            return SandboxExecution(
                duration_ms=int((time.monotonic() - started) * 1000),
                error=_execution_error(exc),
            )
        finally:
            _remove(container)

    # -- compatibility helpers -------------------------------------------
    probe = available


def _kill(container) -> None:
    try:
        container.kill()
    except Exception:  # already exited — nothing to reap
        logger.debug("sandbox container already stopped", exc_info=True)


def _remove(container) -> None:
    if container is None:
        return
    try:
        container.remove(force=True)
    except Exception:  # removal is best-effort cleanup
        logger.warning("sandbox container could not be removed", exc_info=True)


def _read_logs(container, stderr: bool) -> str:
    try:
        return _decode(container.logs(stdout=not stderr, stderr=stderr))
    except Exception:  # logs are evidence, not a precondition
        logger.warning("sandbox logs unavailable", exc_info=True)
        return ""


def _oom_killed(container) -> bool:
    """Detect an OOM kill from the container state (after wait)."""
    try:
        container.reload()
        state = (getattr(container, "attrs", {}) or {}).get("State", {}) or {}
        return bool(state.get("OOMKilled"))
    except Exception:
        logger.debug("sandbox state could not be inspected", exc_info=True)
        return False


def sandbox_available(executor: DockerSandboxExecutor | None = None) -> tuple[bool, str]:
    return (executor or DockerSandboxExecutor()).available()
