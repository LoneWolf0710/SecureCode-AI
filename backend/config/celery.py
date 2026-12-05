"""Celery application for the SecureCode AI async pipeline."""
import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

app = Celery("securecode_ai")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
