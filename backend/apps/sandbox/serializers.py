from rest_framework import serializers

from .models import SandboxRun


class SandboxRunSerializer(serializers.ModelSerializer):
    """Full execution evidence: harness source, verdict, and raw logs (FR-5)."""

    class Meta:
        model = SandboxRun
        fields = [
            "id", "run_type", "language", "image", "verdict", "exit_code",
            "duration_ms", "oom_killed", "network_disabled", "memory_limit",
            "cpu_limit", "test_harness_code", "stdout_logs", "stderr_logs",
            "error_message", "created_at",
        ]
        read_only_fields = fields
