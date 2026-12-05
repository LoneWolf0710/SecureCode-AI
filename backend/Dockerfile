# SecureCode AI backend — shared by Django server and Celery worker
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# git: repo-URL ingestion; build-essential + libpcre: tree-sitter wheels
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

RUN python manage.py collectstatic --noinput || true

EXPOSE 8000

# Default: Django dev-style server; celery worker overrides the command in compose
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
