"""Security tests for authentication, RBAC, CSRF, lockout, session expiry, and rate limiting."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from app.factory import create_app
from app.models.database import User
from config.settings import AppConfig


class TestAuthAndRBAC(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.cfg = AppConfig(
            base_dir=root,
            secret_key="rbac-test-secret-key",
            debug=False,
            database_url=f"sqlite:///{(root / 'auth_test.db').as_posix()}",
            upload_folder=root / "uploads",
            models_dir=root / "models",
            reports_dir=root / "reports",
            logs_dir=root / "logs",
            max_failed_logins=3,
            lockout_seconds=120,
            login_rate_limit_max=6,
            rate_limit_window_seconds=60,
            session_ttl_seconds=300,
        )
        self.app = create_app(self.cfg)
        self.client = self.app.test_client()

    def tearDown(self):
        engine = self.app.extensions.get("db_engine")
        if engine is not None:
            engine.dispose()
        self.tmpdir.cleanup()

    def _login(self, client, username, password):
        resp = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        return resp

    def test_unauthenticated_access_is_blocked(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.client.get("/api/flows").status_code, 401)
        self.assertEqual(self.client.get("/api/admin/users").status_code, 401)

    def test_public_registration_is_disabled(self):
        resp = self.client.post(
            "/api/auth/register",
            json={"username": "attacker", "password": "Password123!"},
        )
        self.assertIn(resp.status_code, (403, 404))

    def test_password_is_hashed_not_plaintext(self):
        with self.app.extensions["session_factory"]() as db:
            admin = db.query(User).filter(User.username == "admin").first()
            self.assertIsNotNone(admin)
            self.assertNotIn(self.cfg.default_admin_password, admin.password_hash)

    def test_all_three_roles_and_privilege_escalation_blocked(self):
        # Admin logs in and creates an analyst + a viewer.
        admin_login = self._login(
            self.client,
            self.cfg.default_admin_username,
            self.cfg.default_admin_password,
        )
        self.assertEqual(admin_login.status_code, 200)
        admin_csrf = admin_login.get_json()["csrf_token"]

        for uname, role in (("analyst1", "security_analyst"), ("viewer1", "viewer")):
            r = self.client.post(
                "/api/admin/users",
                json={
                    "username": uname,
                    "email": f"{uname}@soc.local",
                    "password": "StrongPassword!123",
                    "role": role,
                },
                headers={"X-CSRF-Token": admin_csrf},
            )
            self.assertEqual(r.status_code, 201)

        # Security Analyst checks
        analyst_client = self.app.test_client()
        a_login = self._login(analyst_client, "analyst1", "StrongPassword!123")
        self.assertEqual(a_login.status_code, 200)
        a_csrf = a_login.get_json()["csrf_token"]

        self.assertEqual(analyst_client.get("/api/dashboard").status_code, 200)
        self.assertEqual(analyst_client.get("/api/flows").status_code, 200)
        # Analyst cannot manage users or train models (privilege escalation -> 403).
        self.assertEqual(analyst_client.get("/api/admin/users").status_code, 403)
        self.assertEqual(
            analyst_client.post(
                "/api/model/train-baseline",
                headers={"X-CSRF-Token": a_csrf},
            ).status_code,
            403,
        )

        # Viewer checks
        viewer_client = self.app.test_client()
        v_login = self._login(viewer_client, "viewer1", "StrongPassword!123")
        self.assertEqual(v_login.status_code, 200)
        v_csrf = v_login.get_json()["csrf_token"]

        self.assertEqual(viewer_client.get("/api/dashboard").status_code, 200)
        self.assertEqual(viewer_client.get("/api/alerts").status_code, 200)
        # Viewer cannot modify alerts, upload, generate reports, or access admin routes.
        self.assertEqual(
            viewer_client.patch(
                "/api/alerts/1",
                json={"status": "resolved"},
                headers={"X-CSRF-Token": v_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(
            viewer_client.post(
                "/api/reports/generate/1",
                headers={"X-CSRF-Token": v_csrf},
            ).status_code,
            403,
        )
        self.assertEqual(viewer_client.get("/api/admin/users").status_code, 403)

    def test_csrf_protection_blocks_missing_token(self):
        login_resp = self._login(
            self.client,
            self.cfg.default_admin_username,
            self.cfg.default_admin_password,
        )
        self.assertEqual(login_resp.status_code, 200)

        # POST without X-CSRF-Token -> 403
        no_csrf = self.client.post("/api/model/train-baseline")
        self.assertEqual(no_csrf.status_code, 403)

        # POST with wrong X-CSRF-Token -> 403
        bad_csrf = self.client.post(
            "/api/model/train-baseline",
            headers={"X-CSRF-Token": "wrong-token"},
        )
        self.assertEqual(bad_csrf.status_code, 403)

    def test_account_lockout_and_rate_limiting(self):
        # 3 failed attempts trigger lockout (max_failed_logins=3)
        for _ in range(3):
            resp = self._login(self.client, "admin", "WrongPassword!")
            self.assertEqual(resp.status_code, 401)

        # Even correct password is blocked while locked
        locked_resp = self._login(
            self.client,
            self.cfg.default_admin_username,
            self.cfg.default_admin_password,
        )
        self.assertEqual(locked_resp.status_code, 401)
        self.assertIn("locked", locked_resp.get_json()["error"].lower())

        # Exceeding login_rate_limit_max=6 triggers 429
        for _ in range(2):
            self._login(self.client, "admin", "WrongPassword!")
        rate_resp = self._login(self.client, "admin", "WrongPassword!")
        self.assertEqual(rate_resp.status_code, 429)

    def test_session_expiration_blocks_expired_session(self):
        login_resp = self._login(
            self.client,
            self.cfg.default_admin_username,
            self.cfg.default_admin_password,
        )
        self.assertEqual(login_resp.status_code, 200)

        with self.client.session_transaction() as sess:
            sess["expires_at"] = time.time() - 10

        resp = self.client.get("/api/dashboard")
        self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
