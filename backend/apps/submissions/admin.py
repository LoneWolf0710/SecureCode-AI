from django.contrib import admin

from .models import Artifact, Finding, ScanEvent, Submission, Symbol


class ArtifactInline(admin.TabularInline):
    model = Artifact
    extra = 0
    readonly_fields = ("file_path", "language", "size_bytes", "parse_ok", "symbol_count")


@admin.register(Submission)
class SubmissionAdmin(admin.ModelAdmin):
    list_display = ("id", "user", "source_type", "language", "status", "stage", "created_at")
    list_filter = ("source_type", "language", "status")
    search_fields = ("id", "project_name", "repo_url", "user__email")
    inlines = [ArtifactInline]


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("cwe_id", "title", "severity", "source", "confidence", "file_path", "line_start")
    list_filter = ("severity", "source", "confidence", "cwe_id")
    search_fields = ("title", "file_path", "cwe_id", "raw_rule_id")
    exclude = ("snippet",)


@admin.register(ScanEvent)
class ScanEventAdmin(admin.ModelAdmin):
    list_display = ("submission", "stage", "message", "created_at")
