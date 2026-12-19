import hashlib
import hmac
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path


DB = Path(__file__).with_name("users.sqlite3")
PBKDF2_ITERATIONS = 600_000
SESSION_TTL_SECONDS = 8 * 60 * 60


def connect():
    conn = sqlite3.connect(DB)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )"""
    )
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(lower(username))")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )"""
    )
    return conn


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, encoded):
    try:
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_user(username, password):
    with closing(connect()) as conn, conn:
        try:
            conn.execute(
                "INSERT INTO users(username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, hash_password(password), int(time.time())),
            )
        except sqlite3.IntegrityError:
            return False
    return True


def authenticate(username, password):
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE lower(username)=lower(?)", (username,)
        ).fetchone()
    return bool(row and verify_password(password, row[0]))


def create_session(username):
    token = secrets.token_urlsafe(48)
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT INTO sessions(token_hash, username, expires_at) VALUES (?, ?, ?)",
            (token_hash(token), username, int(time.time()) + SESSION_TTL_SECONDS),
        )
    return token


def get_session(token):
    if not token:
        return None
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT username, expires_at FROM sessions WHERE token_hash=?", (token_hash(token),)
        ).fetchone()
    if not row or row[1] < int(time.time()):
        if row:
            delete_session(token)
        return None
    return row[0]


def delete_session(token):
    if not token:
        return
    with closing(connect()) as conn, conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))


def cleanup_sessions():
    with closing(connect()) as conn, conn:
        conn.execute("DELETE FROM sessions WHERE expires_at<?", (int(time.time()),))
