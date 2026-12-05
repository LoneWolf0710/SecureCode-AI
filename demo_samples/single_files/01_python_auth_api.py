"""Demo File 1: Python Auth & Diagnostics API (multiple security issues)."""
import hashlib
import os
import sqlite3

JWT_SIGNING_SECRET = "sk_live_demo_hardcoded_secret_994812"
DB_PATH = "users.db"


def hash_password(password: str) -> str:
    # Issue 1 (CWE-327): Weak MD5 hash without salt
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def login_user(username: str, password: str) -> dict | None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    pw_hash = hash_password(password)
    # Issue 2 (CWE-89): Unparameterized SQL query string formatting
    query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "username": row[1], "role": row[2], "secret": JWT_SIGNING_SECRET}


def check_host_connectivity(hostname: str) -> int:
    # Issue 3 (CWE-78): OS command injection via os.system
    command = "ping -c 1 " + hostname
    return os.system(command)
