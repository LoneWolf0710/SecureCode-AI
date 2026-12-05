from django.contrib import admin

from .models import SandboxRun


@admin.register(SandboxRun)
class SandboxRunAdmin(admin.ModelAdmin):
    list_display = ("finding", "run_type", "verdict", "language", "exit_code", "duration_ms", "created_at")
    list_filter = ("verdict", "run_type", "language")
    search_fields = ("finding__title", "finding__cwe_id", "finding__file_path")
    readonly_fields = ("stdout_logs", "stderr_logs", "test_harness_code")
