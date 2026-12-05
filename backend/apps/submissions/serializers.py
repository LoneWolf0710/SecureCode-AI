from rest_framework import serializers

from apps.sandbox.serializers import SandboxRunSerializer

from .models import Artifact, Finding, Language, ScanEvent, Submission, Symbol


class SymbolSerializer(serializers.ModelSerializer):
    class Meta:
        model = Symbol
        fields = ["name", "kind", "start_line", "end_line"]


class ArtifactSerializer(serializers.ModelSerializer):
    symbols = SymbolSerializer(many=True, read_only=True)

    class Meta:
        model = Artifact
        fields = ["id", "file_path", "language", "size_bytes", "parse_ok", "symbols", "content"]


class ScanEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanEvent
        fields = ["id", "stage", "message", "created_at"]


class SubmissionSerializer(serializers.ModelSerializer):
    file_count = serializers.IntegerField(source="artifacts.count", read_only=True)
    finding_count = serializers.IntegerField(source="findings.count", read_only=True)
    composite_score = serializers.SerializerMethodField()

    def get_composite_score(self, obj):
        try:
            return obj.scorecard.composite_score
        except Exception:
            return None

    class Meta:
        model = Submission
        fields = [
            "id", "source_type", "language", "status", "project_name", "repo_url",
            "stage", "error_message", "file_count", "finding_count", "composite_score",
            "created_at", "updated_at",
        ]
        read_only_fields = fields


class SubmissionDetailSerializer(SubmissionSerializer):
    artifacts = ArtifactSerializer(many=True, read_only=True)
    events = ScanEventSerializer(many=True, read_only=True)

    class Meta(SubmissionSerializer.Meta):
        fields = SubmissionSerializer.Meta.fields + ["artifacts", "events"]


class FindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = [
            "id", "submission", "cwe_id", "owasp_category", "title",
            "file_path", "line_start", "line_end", "enclosing_symbol", "snippet",
            "severity", "source", "confidence", "explanation", "exploit_hypothesis",
            "tool", "raw_rule_id", "dismissed", "dismissed_note", "created_at",
        ]
        read_only_fields = fields


class FindingDetailSerializer(FindingSerializer):
    """Single-finding evidence chain, including raw sandbox logs (FR-5)."""

    sandbox_runs = SandboxRunSerializer(many=True, read_only=True)

    class Meta(FindingSerializer.Meta):
        fields = FindingSerializer.Meta.fields + ["sandbox_runs"]
        read_only_fields = fields


class FindingDismissSerializer(serializers.Serializer):
    """Justification is required: a dismissal must say why (FR-11)."""

    note = serializers.CharField(max_length=2000, allow_blank=False)


class SnippetSubmissionSerializer(serializers.Serializer):
    language = serializers.ChoiceField(choices=Language.values)
    code = serializers.CharField()
    filename = serializers.CharField(required=False, allow_blank=True, max_length=255)
    project_name = serializers.CharField(required=False, allow_blank=True, max_length=255)


class RepoSubmissionSerializer(serializers.Serializer):
    repo_url = serializers.URLField()
    project_name = serializers.CharField(required=False, allow_blank=True, max_length=255)


class LocalFolderSubmissionSerializer(serializers.Serializer):
    local_path = serializers.CharField(max_length=1024)
    project_name = serializers.CharField(required=False, allow_blank=True, max_length=255)
