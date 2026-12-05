from django.contrib import admin

from .models import Patch


@admin.register(Patch)
class PatchAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "target_file", "status", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("target_file", "explanation", "finding__title")
