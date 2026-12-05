"""
Django settings for SecureCode AI.

Environment-driven configuration with dev fallbacks:
- Database: SQLite locally; PostgreSQL when POSTGRES_* env vars are set (docker-compose).
- Celery: real Redis broker when CELERY_BROKER_URL is set; eager (in-process) mode otherwise
  so the whole pipeline runs on machines without Redis/Docker.
"""
import os
import sys
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env_bool(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in {"1", "true", "yes", "on"}


IS_DESKTOP = env_bool("SECURECODE_DESKTOP", "0")
IS_TESTING = "test" in sys.argv

_explicit_data_dir = os.environ.get("SECURECODE_DATA_DIR", "").strip()
if _explicit_data_dir:
    DATA_DIR = Path(_explicit_data_dir)
elif IS_DESKTOP:
    DATA_DIR = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "SecureCodeAI"
else:
    DATA_DIR = BASE_DIR

if (IS_DESKTOP or _explicit_data_dir) and not IS_TESTING:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

AI_SETTINGS_FILE = "" if IS_TESTING else str(DATA_DIR / "ai_settings.json")
APP_LOCK_FILE = "" if IS_TESTING else str(DATA_DIR / "app_lock.json")
STATIC_RESOURCES_DIR = os.environ.get("SECURECODE_RESOURCES_DIR", "").strip()
FRONTEND_DIST_DIR = Path(
    os.environ.get("SECURECODE_FRONTEND_DIST", str(BASE_DIR.parent / "frontend" / "dist"))
)


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------
SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY", "dev-insecure-secret-key-change-me-in-production"
)
DEBUG = env_bool("DJANGO_DEBUG", "1")
ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get(
        "DJANGO_ALLOWED_HOSTS",
        "localhost,127.0.0.1,backend,testserver",
    ).split(",")
    if h.strip()
]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "rest_framework",
    "rest_framework_simplejwt",
    "corsheaders",
    "django_filters",
    # Project apps
    "apps.accounts",
    "apps.submissions",
    "apps.ai_reasoning",
    "apps.static_crosscheck",
    "apps.merge_engine",
    "apps.sandbox",
    "apps.remediation",
    "apps.scorecard",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "apps.accounts.app_lock.AppLockMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

# ---------------------------------------------------------------------------
# Database — SQLite by default, PostgreSQL when POSTGRES_* provided
# ---------------------------------------------------------------------------
if os.environ.get("POSTGRES_DB"):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ["POSTGRES_DB"],
            "USER": os.environ.get("POSTGRES_USER", "securecode"),
            "PASSWORD": os.environ.get("POSTGRES_PASSWORD", "securecode"),
            "HOST": os.environ.get("POSTGRES_HOST", "db"),
            "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        }
    }
else:
    _sqlite_name = (
        DATA_DIR / "securecode.db"
        if (IS_DESKTOP or _explicit_data_dir) and not IS_TESTING
        else BASE_DIR / "db.sqlite3"
    )
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": _sqlite_name,
        }
    }

AUTH_USER_MODEL = "accounts.User"

# ---------------------------------------------------------------------------
# Auth / JWT
# ---------------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
    "DEFAULT_FILTER_BACKENDS": (
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.OrderingFilter",
    ),
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 50,
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(hours=12),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
}

# ---------------------------------------------------------------------------
# CORS — permissive in dev; tighten via env in production
# ---------------------------------------------------------------------------
CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173,http://tauri.localhost,https://tauri.localhost,tauri://localhost",
    ).split(",")
    if o.strip()
]
if DEBUG or env_bool("CORS_ALLOW_ALL"):
    CORS_ALLOW_ALL_ORIGINS = True
elif IS_DESKTOP:
    CORS_ALLOWED_ORIGIN_REGEXES = [
        r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
        r"^https?://tauri\.localhost$",
        r"^tauri://localhost$",
    ]

# ---------------------------------------------------------------------------
# Celery — Redis broker in prod/compose; eager in-process execution in dev
# ---------------------------------------------------------------------------
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "")
CELERY_TASK_ALWAYS_EAGER = env_bool(
    "CELERY_TASK_ALWAYS_EAGER", "1" if not CELERY_BROKER_URL else "0"
)
CELERY_TASK_EAGER_PROPAGATES = env_bool("CELERY_TASK_EAGER_PROPAGATES", "0")
CELERY_TASK_TRACK_STARTED = True

# ---------------------------------------------------------------------------
# Pipeline tuning knobs
# ---------------------------------------------------------------------------
# Max files accepted per submission (repo uploads)
SUBMISSION_MAX_FILES = int(os.environ.get("SUBMISSION_MAX_FILES", "200"))
# Max bytes per file (larger files are skipped)
SUBMISSION_MAX_FILE_BYTES = int(os.environ.get("SUBMISSION_MAX_FILE_BYTES", str(512 * 1024)))
# Shallow-clone timeout for repo ingestion, seconds
REPO_CLONE_TIMEOUT = int(os.environ.get("REPO_CLONE_TIMEOUT", "60"))
# External static-analysis CLI timeouts, seconds
STATIC_ANALYZER_TIMEOUT = int(os.environ.get("STATIC_ANALYZER_TIMEOUT", "120"))
# Sandbox verification (Phase 3 knobs kept here for single source of config)
SANDBOX_NETWORK = os.environ.get("SANDBOX_NETWORK", "none")
SANDBOX_MEMORY = os.environ.get("SANDBOX_MEMORY", "512m")
SANDBOX_CPUS = os.environ.get("SANDBOX_CPUS", "1")
SANDBOX_TIMEOUT_SECONDS = int(os.environ.get("SANDBOX_TIMEOUT_SECONDS", "10"))
# Runner images (build with `docker compose --profile sandbox build`)
SANDBOX_IMAGE_PYTHON = os.environ.get("SANDBOX_IMAGE_PYTHON", "securecode/python-runner")
SANDBOX_IMAGE_NODE = os.environ.get("SANDBOX_IMAGE_NODE", "securecode/node-runner")
# Unproven AI findings verified per submission (bounds LLM + container cost)
SANDBOX_MAX_FINDINGS = int(os.environ.get("SANDBOX_MAX_FINDINGS", "5"))
# Corrective retries when a generated harness violates the contract
SANDBOX_HARNESS_RETRIES = int(os.environ.get("SANDBOX_HARNESS_RETRIES", "1"))

# ---------------------------------------------------------------------------
# AI reasoning (Phase 2) — never hardcode keys
# ---------------------------------------------------------------------------
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
# auto = Anthropic when its key is set, else OpenAI; force one via env if both are set
AI_PROVIDER = os.environ.get("AI_PROVIDER", "auto").strip().lower()
AI_MODEL_ANTHROPIC = os.environ.get("AI_MODEL_ANTHROPIC", "claude-3-5-sonnet-latest")
AI_MODEL_OPENAI = os.environ.get("AI_MODEL_OPENAI", "gpt-4o")
# Any OpenAI-compatible chat-completions endpoint works here (OpenRouter,
# Azure-style gateways, a local relay): the path appended is /chat/completions.
AI_OPENAI_BASE_URL = os.environ.get(
    "AI_OPENAI_BASE_URL", "https://api.openai.com/v1"
).rstrip("/")
# Some OpenAI-compatible gateways reject `response_format`; disable when they do
AI_OPENAI_JSON_MODE = env_bool("AI_OPENAI_JSON_MODE", "1")
AI_MAX_TOKENS = int(os.environ.get("AI_MAX_TOKENS", "4096"))
AI_TIMEOUT_SECONDS = int(os.environ.get("AI_TIMEOUT_SECONDS", "120"))
# Schema-violation retries per chunk (0 = single attempt)
AI_MAX_RETRIES = int(os.environ.get("AI_MAX_RETRIES", "1"))

# Static language support (v1)
SUPPORTED_LANGUAGES = {"python", "javascript", "typescript", "java"}

# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

if FRONTEND_DIST_DIR.exists() and not IS_TESTING:
    WHITENOISE_ROOT = FRONTEND_DIST_DIR
    WHITENOISE_INDEX_FILE = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "simple": {"format": "{asctime} {levelname} {name} {message}", "style": "{"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "simple"},
    },
    "root": {"handlers": ["console"], "level": os.environ.get("LOG_LEVEL", "INFO")},
}
