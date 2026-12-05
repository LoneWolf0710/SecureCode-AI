from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView

from .views import (
    AppLockSetupView,
    AppLockStatusView,
    AppLockTriggerView,
    AppLockUnlockView,
    CurrentUserView,
    LocalSessionView,
    LoginView,
)

urlpatterns = [
    path("login", LoginView.as_view(), name="login"),
    path("session", LocalSessionView.as_view(), name="local-session"),
    path("token/refresh", TokenRefreshView.as_view(), name="token-refresh"),
    path("me", CurrentUserView.as_view(), name="me"),
    path("lock", AppLockStatusView.as_view(), name="app-lock-status"),
    path("lock/setup", AppLockSetupView.as_view(), name="app-lock-setup"),
    path("lock/lock", AppLockTriggerView.as_view(), name="app-lock-trigger"),
    path("lock/unlock", AppLockUnlockView.as_view(), name="app-lock-unlock"),
]
