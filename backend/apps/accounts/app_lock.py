"""Desktop/local App Lock password protection store & server-side lock middleware."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.http import JsonResponse

_LOCK = threading.Lock()
# Maps resolved APP_LOCK_FILE path -> bool (True = currently locked).
_RUNTIME_LOCKED: dict[str, bool] = {}

EXEMPT_API_PREFIXES = (
    "/api/health",
    "/api/auth/lock",
)


def _lock_path() -> Path | None:
    raw = str(getattr(settings, "APP_LOCK_FILE", "") or "").strip()
    return Path(raw) if raw else None


def load_lock_config() -> dict[str, Any]:
    path = _lock_path()
    if path is None or not path.exists():
        return {"enabled": False, "lock_on_startup": True, "password_hash": ""}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"enabled": False, "lock_on_startup": True, "password_hash": ""}
        return {
            "enabled": bool(data.get("enabled", False)) and bool(data.get("password_hash")),
            "lock_on_startup": bool(data.get("lock_on_startup", True)),
            "password_hash": str(data.get("password_hash") or ""),
            "updated_at": data.get("updated_at") or "",
        }
    except (OSError, ValueError):
        return {"enabled": False, "lock_on_startup": True, "password_hash": ""}


def _save_lock_config(data: dict[str, Any]) -> None:
    path = _lock_path()
    if path is None:
        raise RuntimeError("APP_LOCK_FILE is not configured.")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".app_lock_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def is_app_locked() -> bool:
    """Return True if App Lock is enabled and the runtime session is currently locked."""
    path = _lock_path()
    if path is None:
        return False
    cfg = load_lock_config()
    if not cfg["enabled"]:
        return False
    key = str(path.resolve())
    with _LOCK:
        if key not in _RUNTIME_LOCKED:
            _RUNTIME_LOCKED[key] = bool(cfg["lock_on_startup"])
        return _RUNTIME_LOCKED[key]


def get_lock_status() -> dict[str, Any]:
    cfg = load_lock_config()
    return {
        "enabled": cfg["enabled"],
        "lock_on_startup": cfg["lock_on_startup"],
        "locked": is_app_locked(),
    }


def lock_app() -> dict[str, Any]:
    path = _lock_path()
    cfg = load_lock_config()
    if path is None or not cfg["enabled"]:
        raise ValueError("Set an App Lock password first before locking.")
    with _LOCK:
        _RUNTIME_LOCKED[str(path.resolve())] = True
    return get_lock_status()


def unlock_app(password: str) -> bool:
    path = _lock_path()
    cfg = load_lock_config()
    if not cfg["enabled"]:
        return True
    if not password or not check_password(password, cfg["password_hash"]):
        return False
    if path is not None:
        with _LOCK:
            _RUNTIME_LOCKED[str(path.resolve())] = False
    return True


def configure_app_lock(
    enabled: bool,
    new_password: str = "",
    current_password: str = "",
    lock_on_startup: bool = True,
) -> dict[str, Any]:
    path = _lock_path()
    if path is None:
        raise RuntimeError("APP_LOCK_FILE is not configured.")
    cfg = load_lock_config()

    # Modifying or disabling an active lock requires the current password
    if cfg["enabled"]:
        if not current_password or not check_password(current_password, cfg["password_hash"]):
            raise PermissionError("Current App Lock password is incorrect.")

    if not enabled:
        _save_lock_config(
            {
                "enabled": False,
                "lock_on_startup": True,
                "password_hash": "",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        with _LOCK:
            _RUNTIME_LOCKED[str(path.resolve())] = False
        return get_lock_status()

    pw_hash = cfg["password_hash"]
    if new_password:
        if len(new_password) < 4:
            raise ValueError("Password must be at least 4 characters.")
        pw_hash = make_password(new_password)
    elif not pw_hash:
        raise ValueError("Please enter a password (at least 4 characters).")

    _save_lock_config(
        {
            "enabled": True,
            "lock_on_startup": bool(lock_on_startup),
            "password_hash": pw_hash,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    with _LOCK:
        _RUNTIME_LOCKED[str(path.resolve())] = False
    return get_lock_status()


class AppLockMiddleware:
    """Blocks protected API routes with HTTP 423 while App Lock is active."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path or "/"
        if path.startswith("/api/") and not any(path.startswith(p) for p in EXEMPT_API_PREFIXES):
            if is_app_locked():
                return JsonResponse(
                    {
                        "detail": "Application is locked. Enter your password to unlock.",
                        "locked": True,
                    },
                    status=423,
                )
        return self.get_response(request)
