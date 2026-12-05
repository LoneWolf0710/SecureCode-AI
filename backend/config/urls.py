"""URL configuration for SecureCode AI."""
from django.conf import settings
from django.contrib import admin
from django.http import HttpResponse, HttpResponseNotFound
from django.urls import include, path, re_path


def spa_index(request):
    """Serve the built React SPA when bundled for desktop / single-process mode."""
    index_file = settings.FRONTEND_DIST_DIR / "index.html"
    if not index_file.exists():
        return HttpResponseNotFound(
            "Frontend build not found. Run 'npm run build' in frontend/ or start Vite dev server."
        )
    return HttpResponse(index_file.read_text(encoding="utf-8"), content_type="text/html; charset=utf-8")


urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/auth/", include("apps.accounts.urls")),
    path("api/", include("apps.ai_reasoning.urls")),
    path("api/", include("apps.submissions.urls")),
    path("api/", include("apps.remediation.urls")),
    path("api/", include("apps.scorecard.urls")),
    re_path(r"^(?!api/|admin/|static/).*$", spa_index, name="spa-index"),
]
