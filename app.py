"""Flask + SQLite banking API with JWT login. For learning only."""

import os
import secrets
import sqlite3
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, abort, current_app, g, jsonify, request
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt_identity,
    jwt_required,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIRECTORY = Path(__file__).resolve().parent
EXAMPLE_SECRET = "replace-me-with-a-long-random-secret-value"
MAX_PASSWORD_LENGTH = 256

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer', 'admin'))
);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    account_number TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    balance_cents INTEGER NOT NULL CHECK (balance_cents >= 0),
    owner_id INTEGER NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    transaction_type TEXT NOT NULL
        CHECK (transaction_type IN ('deposit', 'withdrawal')),
    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
    description TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

# username, demo password, full name, role
DEMO_USERS = [
    ("rainy", "RainyDemo123!", "Rainy Reaksmey", "customer"),
    ("sokha", "SokhaDemo123!", "Sokha Demo", "customer"),
    ("admin", "AdminDemo123!", "Demo Administrator", "admin"),
]

# account number, name, balance in cents, owner's username
DEMO_ACCOUNTS = [
    ("ACC-1001", "Everyday", 125050, "rainy"),
    ("ACC-1002", "Savings", 500000, "rainy"),
    ("ACC-2001", "Everyday", 88000, "sokha"),
]

# account number, type, amount in cents, description
DEMO_TRANSACTIONS = [
    ("ACC-1001", "deposit", 150000, "Salary"),
    ("ACC-1001", "withdrawal", 24950, "Groceries"),
    ("ACC-1002", "deposit", 500000, "Savings transfer"),
    ("ACC-2001", "deposit", 88000, "Salary"),
]


def get_db():
    """Open one SQLite connection for the current request."""
    if "database" not in g:
        g.database = sqlite3.connect(current_app.config["DATABASE_PATH"])
        g.database.row_factory = sqlite3.Row
        g.database.execute("PRAGMA foreign_keys = ON")
    return g.database


def close_db(error=None):
    database = g.pop("database", None)
    if database is not None:
        database.close()


def initialize_database():
    """Create the tables and add the demo data once."""
    database = get_db()
    database.executescript(SCHEMA)
    if database.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        return

    user_ids = {}
    for username, password, full_name, role in DEMO_USERS:
        cursor = database.execute(
            "INSERT INTO users (username, password_hash, full_name, role)"
            " VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), full_name, role),
        )
        user_ids[username] = cursor.lastrowid

    account_ids = {}
    for number, name, balance_cents, owner in DEMO_ACCOUNTS:
        cursor = database.execute(
            "INSERT INTO accounts (account_number, name, balance_cents, owner_id)"
            " VALUES (?, ?, ?, ?)",
            (number, name, balance_cents, user_ids[owner]),
        )
        account_ids[number] = cursor.lastrowid

    for number, kind, amount_cents, description in DEMO_TRANSACTIONS:
        database.execute(
            "INSERT INTO transactions"
            " (account_id, transaction_type, amount_cents, description)"
            " VALUES (?, ?, ?, ?)",
            (account_ids[number], kind, amount_cents, description),
        )
    database.commit()


def format_money(cents):
    return f"{cents // 100}.{cents % 100:02d}"


def public_user(row):
    """Never include the password hash in a response."""
    return {
        "id": row["id"],
        "username": row["username"],
        "full_name": row["full_name"],
        "role": row["role"],
    }


def current_user():
    """Load the user named by the token, reading the role from the database."""
    user = get_db().execute(
        "SELECT * FROM users WHERE id = ?", (get_jwt_identity(),)
    ).fetchone()
    if user is None:
        abort(401, "The user for this token no longer exists")
    return user


def create_app(test_config=None):
    load_dotenv(BASE_DIRECTORY / ".env")

    app = Flask(__name__)
    secret = os.getenv("JWT_SECRET_KEY")
    if not secret or secret == EXAMPLE_SECRET:
        # No real secret set: use a random one. Tokens stop working on restart.
        secret = secrets.token_urlsafe(32)

    app.config.update(
        JWT_SECRET_KEY=secret,
        JWT_ACCESS_TOKEN_EXPIRES=timedelta(
            minutes=int(os.getenv("JWT_ACCESS_TOKEN_MINUTES", "30"))
        ),
        DATABASE_PATH=str(BASE_DIRECTORY / os.getenv("DATABASE_PATH", "banking.db")),
    )
    app.config.update(test_config or {})

    jwt = JWTManager(app)
    app.teardown_appcontext(close_db)

    # Checked when the username does not exist, so a login for an unknown user
    # takes as long as one for a real user. Otherwise the response time would
    # reveal which usernames exist.
    dummy_hash = generate_password_hash(secrets.token_urlsafe(16))

    @jwt.unauthorized_loader
    def missing_token(reason):
        return jsonify(error="unauthorized", message=reason), 401

    @jwt.invalid_token_loader
    def invalid_token(reason):
        return jsonify(error="unauthorized", message="Invalid token"), 401

    @app.errorhandler(HTTPException)
    def http_error(error):
        name = error.name.lower().replace(" ", "_")
        return jsonify(error=name, message=error.description), error.code

    @app.get("/")
    def home():
        return jsonify(
            message="Python Flask JWT Banking API",
            login="POST /api/auth/login",
            endpoints=[
                "GET /api/health",
                "GET /api/me",
                "GET /api/accounts",
                "GET /api/transactions",
                "GET /api/admin/users",
            ],
        )

    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}
        username = data.get("username")
        password = data.get("password")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username.strip()
            or not password
            or len(password) > MAX_PASSWORD_LENGTH
        ):
            abort(400, "username and password are required")

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username.strip(),)
        ).fetchone()
        stored_hash = user["password_hash"] if user else dummy_hash
        password_ok = check_password_hash(stored_hash, password)
        if user is None or not password_ok:
            return jsonify(
                error="invalid_credentials",
                message="Invalid username or password",
            ), 401

        token = create_access_token(
            identity=str(user["id"]),
            additional_claims={"role": user["role"]},
        )
        return jsonify(
            access_token=token,
            token_type="Bearer",
            expires_in=int(app.config["JWT_ACCESS_TOKEN_EXPIRES"].total_seconds()),
            user=public_user(user),
        )

    @app.get("/api/me")
    @jwt_required()
    def me():
        return jsonify(user=public_user(current_user()))

    @app.get("/api/accounts")
    @jwt_required()
    def accounts():
        user = current_user()
        query = "SELECT * FROM accounts"
        params = []
        if user["role"] != "admin":
            query += " WHERE owner_id = ?"
            params.append(user["id"])
        rows = get_db().execute(query + " ORDER BY account_number", params).fetchall()
        return jsonify(
            total=len(rows),
            accounts=[
                {
                    "account_number": row["account_number"],
                    "name": row["name"],
                    "currency": row["currency"],
                    "balance": format_money(row["balance_cents"]),
                }
                for row in rows
            ],
        )

    @app.get("/api/transactions")
    @jwt_required()
    def transactions():
        user = current_user()
        try:
            limit = int(request.args.get("limit", "20"))
        except ValueError:
            limit = 0
        if not 1 <= limit <= 100:
            abort(400, "limit must be a number between 1 and 100")

        conditions = []
        params = []
        if user["role"] != "admin":
            conditions.append("accounts.owner_id = ?")
            params.append(user["id"])
        account_number = request.args.get("account_number")
        if account_number:
            conditions.append("accounts.account_number = ?")
            params.append(account_number)

        query = (
            "SELECT transactions.*, accounts.account_number FROM transactions"
            " JOIN accounts ON accounts.id = transactions.account_id"
        )
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY transactions.id DESC LIMIT ?"
        rows = get_db().execute(query, [*params, limit]).fetchall()
        return jsonify(
            total=len(rows),
            transactions=[
                {
                    "id": row["id"],
                    "account_number": row["account_number"],
                    "type": row["transaction_type"],
                    "amount": format_money(row["amount_cents"]),
                    "description": row["description"],
                    "created_at": row["created_at"],
                }
                for row in rows
            ],
        )

    @app.get("/api/admin/users")
    @jwt_required()
    def admin_users():
        if current_user()["role"] != "admin":
            abort(403, "Administrator access required")
        rows = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
        return jsonify(total=len(rows), users=[public_user(row) for row in rows])

    with app.app_context():
        initialize_database()

    return app


if __name__ == "__main__":
    create_app().run()
