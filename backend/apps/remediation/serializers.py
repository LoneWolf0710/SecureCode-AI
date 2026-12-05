from rest_framework import serializers

from apps.submissions.models import Artifact

from .models import Patch, PatchStatus
from .patches import PatchError, apply_search_replace


class PatchSerializer(serializers.ModelSerializer):
    finding_id = serializers.UUIDField(source="finding.id", read_only=True)
    cwe_id = serializers.CharField(source="finding.cwe_id", read_only=True)
    finding_title = serializers.CharField(source="finding.title", read_only=True)
    sandbox_verdict = serializers.CharField(
        source="sandbox_run.verdict", read_only=True, default=None
    )
    ast_valid = serializers.SerializerMethodField()
    remediation_strategy = serializers.SerializerMethodField()

    def get_ast_valid(self, obj: Patch) -> bool:
        if obj.status == PatchStatus.VERIFIED:
            return True
        artifact = Artifact.objects.filter(
            submission=obj.finding.submission, file_path=obj.target_file
        ).first()
        if not artifact:
            return False
        language = artifact.language or obj.finding.submission.language
        try:
            apply_search_replace(
                artifact.content,
                obj.search_block,
                obj.replace_block,
                target_language=language,
            )
            return True
        except PatchError:
            return False

    def get_remediation_strategy(self, obj: Patch) -> str:
        return "search_and_replace"

    class Meta:
        model = Patch
        fields = [
            "id",
            "finding_id",
            "cwe_id",
            "finding_title",
            "target_file",
            "search_block",
            "replace_block",
            "explanation",
            "status",
            "error_message",
            "sandbox_verdict",
            "ast_valid",
            "remediation_strategy",
            "created_at",
        ]
        read_only_fields = fields


class RemediateRequestSerializer(serializers.Serializer):
    verify = serializers.BooleanField(
        default=True,
        required=False,
        help_text="Whether to run post-patch sandbox verification",
    )
