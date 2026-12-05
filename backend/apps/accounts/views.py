from django.contrib.auth import get_user_model
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView

from .app_lock import configure_app_lock, get_lock_status, lock_app, unlock_app
from .serializers import RoleTokenObtainPairSerializer, UserSerializer

User = get_user_model()


class LoginView(TokenObtainPairView):
    """POST /api/auth/login — returns JWT access/refresh + user profile."""

    serializer_class = RoleTokenObtainPairSerializer
    permission_classes = [permissions.AllowAny]


class CurrentUserView(APIView):
    """GET /api/auth/me — profile of the authenticated user."""

    def get(self, request):
        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)


class AppLockStatusView(APIView):
    """GET /api/auth/lock — public status check so UI knows if app is locked."""

    permission_classes = [permissions.AllowAny]
    authentication_classes = []

    def get(self, request):
        return Response(get_lock_status(), status=status.HTTP_200_OK)


class AppLockSetupView(APIView):
    """POST /api/auth/lock/setup — enable, change, or disable App Lock password."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        enabled = bool(data.get("enabled", True))
        new_password = str(data.get("password") or "")
        current_password = str(data.get("current_password") or "")
        lock_on_startup = bool(data.get("lock_on_startup", True))
        try:
            state = configure_app_lock(
                enabled=enabled,
                new_password=new_password,
                current_password=current_password,
                lock_on_startup=lock_on_startup,
            )
            return Response(state, status=status.HTTP_200_OK)
        except PermissionError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


class AppLockTriggerView(APIView):
    """POST /api/auth/lock/lock — immediately lock the application."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        try:
            return Response(lock_app(), status=status.HTTP_200_OK)
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class AppLockUnlockView(APIView):
    """POST /api/auth/lock/unlock — verify App Lock password and issue session JWT."""

    permission_classes = [permissions.AllowAny]
    authentication_classes = []

    def post(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        password = str(data.get("password") or "")
        if not unlock_app(password):
            return Response(
                {"detail": "Incorrect App Lock password."},
                status=status.HTTP_403_FORBIDDEN,
            )

        user = _get_or_create_local_user()
        return Response({**get_lock_status(), "unlocked": True, **_issue_user_tokens(user)}, status=status.HTTP_200_OK)


class LocalSessionView(APIView):
    """POST /api/auth/session — issue local workspace JWT in desktop/dev mode."""

    permission_classes = [permissions.AllowAny]
    authentication_classes = []

    def post(self, request):
        from django.conf import settings

        if not (
            getattr(settings, "IS_DESKTOP", False)
            or getattr(settings, "DEBUG", False)
            or getattr(settings, "IS_TESTING", False)
        ):
            return Response(
                {"detail": "Local auto-session is disabled outside desktop mode."},
                status=status.HTTP_403_FORBIDDEN,
            )
        user = _get_or_create_local_user()
        return Response(_issue_user_tokens(user), status=status.HTTP_200_OK)


def _get_or_create_local_user():
    user = (
        User.objects.filter(email="dev@securecode.ai", is_active=True).first()
        or User.objects.filter(is_active=True).order_by("created_at").first()
    )
    if user is None:
        user = User.objects.create_user(
            email="dev@securecode.ai",
            password="devpass123",
            role="developer",
            full_name="Security Workspace",
            is_staff=True,
        )
    return user


def _issue_user_tokens(user) -> dict:
    refresh = RefreshToken.for_user(user)
    refresh["email"] = user.email
    refresh["role"] = user.role
    refresh["full_name"] = user.full_name
    return {
        "refresh": str(refresh),
        "access": str(refresh.access_token),
        "user": UserSerializer(user).data,
    }
