"""Single-process Windows desktop server entry point for SecureCode AI.

Runs Django migrations in %LOCALAPPDATA%\\SecureCodeAI, seeds local default
accounts if missing, serves both /api/* and the built React SPA over localhost
via Waitress, and supports PyInstaller frozen execution (including internal
Bandit / Semgrep static tool sub-invocations).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def _maybe_run_internal_tool() -> None:
    """Dispatch `--internal-tool <bandit|semgrep> ...` when running frozen."""
    if len(sys.argv) >= 3 and sys.argv[1] == "--internal-tool":
        tool = sys.argv[2]
        sys.argv = [tool, *sys.argv[3:]]
        if tool == "bandit":
            from bandit.cli.main import main as bandit_main

            sys.exit(bandit_main())
        if tool == "semgrep":
            from semgrep.cli import cli as semgrep_cli

            sys.exit(semgrep_cli())
        sys.stderr.write(f"Unknown internal tool: {tool}\n")
        sys.exit(2)


def _configure_environment() -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    os.environ.setdefault("SECURECODE_DESKTOP", "1")
    os.environ.setdefault("DJANGO_DEBUG", "0")

    if getattr(sys, "frozen", False):
        bundle_dir = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        os.environ.setdefault("SECURECODE_RESOURCES_DIR", str(bundle_dir))
        dist_dir = bundle_dir / "frontend_dist"
        if dist_dir.exists():
            os.environ.setdefault("SECURECODE_FRONTEND_DIST", str(dist_dir))
    else:
        backend_dir = Path(__file__).resolve().parent
        if str(backend_dir) not in sys.path:
            sys.path.insert(0, str(backend_dir))


def _ensure_local_accounts() -> None:
    from django.contrib.auth import get_user_model

    User = get_user_model()
    defaults = [
        ("dev@securecode.ai", "devpass123", "developer", "Local Developer", True),
        ("evaluator@securecode.ai", "devpass123", "hiring_manager", "Local Evaluator", False),
    ]
    for email, password, role, full_name, is_staff in defaults:
        if not User.objects.filter(email=email).exists():
            user = User.objects.create_user(
                email=email,
                password=password,
                role=role,
                full_name=full_name,
                is_staff=is_staff,
            )
            user.save()


def main() -> None:
    _maybe_run_internal_tool()

    parser = argparse.ArgumentParser(description="SecureCode AI Desktop Server")
    parser.add_argument(
        "--host",
        default=os.environ.get("SECURECODE_HOST", "127.0.0.1"),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("SECURECODE_PORT", "18420")),
    )
    args = parser.parse_args()

    _configure_environment()

    import django
    from django.core.management import call_command

    django.setup()
    call_command("migrate", interactive=False, verbosity=0)
    _ensure_local_accounts()

    from config.wsgi import application
    from waitress import serve

    print(f"SecureCode AI desktop server listening on http://{args.host}:{args.port}", flush=True)
    serve(application, host=args.host, port=args.port, threads=8)


if __name__ == "__main__":
    main()
