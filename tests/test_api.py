import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as banking  # noqa: E402
from flask_jwt_extended import create_access_token  # noqa: E402


class BankingApiTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.app = banking.create_app({
            "TESTING": True,
            "JWT_SECRET_KEY": "test-only-secret-that-is-longer-than-32-bytes",
            "JWT_ACCESS_TOKEN_EXPIRES": timedelta(minutes=30),
            "DATABASE_PATH": str(Path(self.directory.name) / "test.db"),
        })
        self.client = self.app.test_client()

    def login(self, username, password):
        return self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )

    def get(self, path, username=None):
        headers = {}
        if username:
            passwords = {user[0]: user[1] for user in banking.DEMO_USERS}
            token = self.login(username, passwords[username]).get_json()["access_token"]
            headers["Authorization"] = f"Bearer {token}"
        return self.client.get(path, headers=headers)

    def test_health_is_public(self):
        self.assertEqual(self.get("/api/health").get_json(), {"status": "ok"})

    def test_successful_login(self):
        response = self.login("rainy", "RainyDemo123!")
        body = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(body["token_type"], "Bearer")
        self.assertEqual(body["expires_in"], 1800)
        self.assertNotIn("password_hash", response.get_data(as_text=True))

    def test_wrong_password_and_unknown_user_look_the_same(self):
        wrong = self.login("rainy", "wrong")
        unknown = self.login("nobody", "wrong")
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.get_json(), unknown.get_json())

    def test_unknown_user_still_checks_a_password_hash(self):
        """Guards against revealing usernames through the response time."""
        with patch.object(
            banking, "check_password_hash", wraps=banking.check_password_hash
        ) as check:
            self.login("nobody", "wrong")
        check.assert_called_once()

    def test_bad_login_bodies_return_400(self):
        for body in ([1], "text", 5, None, {}, {"username": 1, "password": 2},
                     {"username": "rainy"}, {"username": "rainy", "password": "x" * 257}):
            with self.subTest(body=body):
                response = self.client.post("/api/auth/login", json=body)
                self.assertEqual(response.status_code, 400)

    def test_protected_routes_need_a_token(self):
        for path in ("/api/me", "/api/accounts", "/api/transactions", "/api/admin/users"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path).status_code, 401)

    def test_bad_and_expired_tokens_are_rejected(self):
        with self.app.app_context():
            expired = create_access_token("1", expires_delta=timedelta(seconds=-60))
            deleted_user = create_access_token("999")
        for token in (expired, deleted_user, "not-a-token"):
            response = self.client.get(
                "/api/me", headers={"Authorization": f"Bearer {token}"}
            )
            self.assertEqual(response.status_code, 401)

    def test_current_user(self):
        user = self.get("/api/me", "rainy").get_json()["user"]
        self.assertEqual((user["username"], user["role"]), ("rainy", "customer"))

    def test_customer_sees_only_own_accounts(self):
        accounts = self.get("/api/accounts", "rainy").get_json()["accounts"]
        numbers = [account["account_number"] for account in accounts]
        self.assertEqual(numbers, ["ACC-1001", "ACC-1002"])

    def test_customer_sees_only_own_transactions(self):
        rows = self.get("/api/transactions", "rainy").get_json()["transactions"]
        self.assertEqual(
            {row["account_number"] for row in rows}, {"ACC-1001", "ACC-1002"}
        )
        other = self.get("/api/transactions?account_number=ACC-2001", "rainy")
        self.assertEqual(other.get_json()["total"], 0)

    def test_transaction_limit_is_checked(self):
        for limit in ("0", "101", "-1", "abc"):
            with self.subTest(limit=limit):
                response = self.get(f"/api/transactions?limit={limit}", "rainy")
                self.assertEqual(response.status_code, 400)
        self.assertEqual(
            self.get("/api/transactions?limit=1", "rainy").get_json()["total"], 1
        )

    def test_customer_cannot_list_users(self):
        self.assertEqual(self.get("/api/admin/users", "rainy").status_code, 403)

    def test_admin_can_list_users_and_all_accounts(self):
        response = self.get("/api/admin/users", "admin")
        self.assertEqual(response.get_json()["total"], 3)
        self.assertNotIn("password_hash", response.get_data(as_text=True))
        self.assertEqual(self.get("/api/accounts", "admin").get_json()["total"], 3)


if __name__ == "__main__":
    unittest.main()
