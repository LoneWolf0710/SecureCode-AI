"""Auth surface tests (guide §8): login, JWT claims, profile, role handling."""
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient, APITestCase

from .models import UserRole

User = get_user_model()


class UserModelTests(TestCase):
    def test_email_is_the_username_field_and_uuid_is_the_pk(self):
        user = User.objects.create_user("dev@example.com", "pass12345")
        self.assertEqual(user.USERNAME_FIELD, "email")
        self.assertEqual(str(user.id).count("-"), 4)  # UUID shaped
        self.assertEqual(user.role, UserRole.DEVELOPER)
        self.assertTrue(user.check_password("pass12345"))

    def test_email_is_required(self):
        with self.assertRaises(ValueError):
            User.objects.create_user("", "pass12345")

    def test_email_is_normalized_so_case_cannot_duplicate_an_account(self):
        User.objects.create_user("dev@example.com", "pass12345")
        self.assertFalse(User.objects.filter(email="DEV@example.com").exists())
        self.assertTrue(User.objects.filter(email="dev@example.com").exists())

    def test_is_evaluator_covers_exactly_the_two_assessor_roles(self):
        evaluators = {UserRole.HIRING_MANAGER, UserRole.EDUCATOR}
        for role in UserRole.values:
            user = User(email=f"{role}@example.com", role=role)
            self.assertEqual(user.is_evaluator, role in evaluators, role)

    def test_superuser_gets_staff_and_superuser_flags(self):
        admin = User.objects.create_superuser("admin@example.com", "pass12345")
        self.assertTrue(admin.is_staff)
        self.assertTrue(admin.is_superuser)


class LoginApiTests(APITestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            "lead@example.com", "pass12345", full_name="Lead Dev",
            role=UserRole.SECURITY_LEAD,
        )

    def test_login_returns_access_refresh_and_profile(self):
        response = self.client.post(
            "/api/auth/login",
            {"email": "lead@example.com", "password": "pass12345"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("access", response.data)
        self.assertIn("refresh", response.data)
        self.assertEqual(response.data["user"]["email"], "lead@example.com")
        self.assertEqual(response.data["user"]["role"], UserRole.SECURITY_LEAD)
        self.assertTrue(response.data["user"]["is_evaluator"] is False)

    def test_login_never_leaks_the_password_hash(self):
        response = self.client.post(
            "/api/auth/login",
            {"email": "lead@example.com", "password": "pass12345"},
            format="json",
        )
        body = str(response.data)
        self.assertNotIn("pbkdf2", body)
        self.assertNotIn("password", response.data["user"])

    def test_access_token_carries_role_and_email_claims(self):
        import jwt  # simplejwt's dependency

        response = self.client.post(
            "/api/auth/login",
            {"email": "lead@example.com", "password": "pass12345"},
            format="json",
        )
        payload = jwt.decode(response.data["access"], options={"verify_signature": False})
        self.assertEqual(payload["email"], "lead@example.com")
        self.assertEqual(payload["role"], UserRole.SECURITY_LEAD)
        self.assertEqual(payload["full_name"], "Lead Dev")

    def test_wrong_password_is_rejected(self):
        response = self.client.post(
            "/api/auth/login",
            {"email": "lead@example.com", "password": "wrong"},
            format="json",
        )
        self.assertEqual(response.status_code, 401)

    def test_unknown_email_is_rejected_without_revealing_which_part_failed(self):
        response = self.client.post(
            "/api/auth/login",
            {"email": "nobody@example.com", "password": "pass12345"},
            format="json",
        )
        self.assertEqual(response.status_code, 401)

    def test_inactive_user_cannot_log_in(self):
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        response = self.client.post(
            "/api/auth/login",
            {"email": "lead@example.com", "password": "pass12345"},
            format="json",
        )
        self.assertEqual(response.status_code, 401)


class CurrentUserApiTests(APITestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            "dev@example.com", "pass12345", role=UserRole.DEVELOPER
        )

    def test_me_requires_authentication(self):
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

    def test_me_returns_the_authenticated_profile(self):
        self.client.force_authenticate(self.user)
        response = self.client.get("/api/auth/me")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["email"], "dev@example.com")
        self.assertEqual(response.data["role"], UserRole.DEVELOPER)

    def test_evaluator_role_is_reported_through_the_api(self):
        educator = User.objects.create_user(
            "ta@example.com", "pass12345", role=UserRole.EDUCATOR
        )
        self.client.force_authenticate(educator)
        self.assertTrue(self.client.get("/api/auth/me").data["is_evaluator"])

    def test_token_refresh_issues_a_new_access_token(self):
        login = APIClient().post(
            "/api/auth/login",
            {"email": "dev@example.com", "password": "pass12345"},
            format="json",
        )
        response = self.client.post(
            "/api/auth/token/refresh", {"refresh": login.data["refresh"]}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("access", response.data)


class AppLockApiTests(APITestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            "dev@securecode.ai", "devpass123", role=UserRole.DEVELOPER
        )

    def test_app_lock_lifecycle_blocks_api_when_locked_and_unlocks_with_password(self):
        import tempfile
        from pathlib import Path
        from django.test import override_settings

        with tempfile.TemporaryDirectory() as tmp:
            lock_file = str(Path(tmp) / "app_lock.json")
            with override_settings(APP_LOCK_FILE=lock_file):
                # 1. Initially disabled
                status_res = self.client.get("/api/auth/lock")
                self.assertEqual(status_res.status_code, 200)
                self.assertFalse(status_res.json()["enabled"])
                self.assertFalse(status_res.json()["locked"])

                # 2. Setup password
                self.client.force_authenticate(self.user)
                setup_res = self.client.post(
                    "/api/auth/lock/setup",
                    {"enabled": True, "password": "my-secret-lock", "lock_on_startup": True},
                    format="json",
                )
                self.assertEqual(setup_res.status_code, 200)
                self.assertTrue(setup_res.json()["enabled"])
                self.assertFalse(setup_res.json()["locked"])

                # 3. Trigger lock -> protected API endpoints return 423 Locked
                lock_res = self.client.post("/api/auth/lock/lock")
                self.assertEqual(lock_res.status_code, 200)
                self.assertTrue(lock_res.json()["locked"])

                blocked = self.client.get("/api/submissions")
                self.assertEqual(blocked.status_code, 423)
                self.assertTrue(blocked.json()["locked"])

                # 4. Wrong password fails with 403 and remains locked
                bad_unlock = self.client.post(
                    "/api/auth/lock/unlock", {"password": "wrong"}, format="json"
                )
                self.assertEqual(bad_unlock.status_code, 403)
                self.assertEqual(self.client.get("/api/submissions").status_code, 423)

                # 5. Correct password unlocks and issues JWT
                ok_unlock = self.client.post(
                    "/api/auth/lock/unlock", {"password": "my-secret-lock"}, format="json"
                )
                self.assertEqual(ok_unlock.status_code, 200)
                self.assertTrue(ok_unlock.json()["unlocked"])
                self.assertIn("access", ok_unlock.json())
                self.assertEqual(self.client.get("/api/submissions").status_code, 200)

                # 6. Disabling requires current password
                bad_disable = self.client.post(
                    "/api/auth/lock/setup",
                    {"enabled": False, "current_password": "wrong"},
                    format="json",
                )
                self.assertEqual(bad_disable.status_code, 403)

                ok_disable = self.client.post(
                    "/api/auth/lock/setup",
                    {"enabled": False, "current_password": "my-secret-lock"},
                    format="json",
                )
                self.assertEqual(ok_disable.status_code, 200)
                self.assertFalse(ok_disable.json()["enabled"])

                # 7. Auto-session issues JWT when unlocked, returns 423 when locked,
                #    and is blocked (403) when IS_DESKTOP/DEBUG/IS_TESTING are all False.
                sess = self.client.post("/api/auth/session")
                self.assertEqual(sess.status_code, 200)
                self.assertIn("access", sess.json())

                with override_settings(IS_DESKTOP=False, DEBUG=False, IS_TESTING=False):
                    prod_sess = self.client.post("/api/auth/session")
                    self.assertEqual(prod_sess.status_code, 403)

                self.client.force_authenticate(self.user)
                self.client.post(
                    "/api/auth/lock/setup",
                    {"enabled": True, "password": "lock2", "lock_on_startup": True},
                    format="json",
                )
                self.client.post("/api/auth/lock/lock")
                self.client.force_authenticate(user=None)
                locked_sess = self.client.post("/api/auth/session")
                self.assertEqual(locked_sess.status_code, 423)
