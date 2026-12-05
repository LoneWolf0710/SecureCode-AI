"""Mini Folder Project (2/3): Database & credential helpers."""
import hashlib
import sqlite3

ADMIN_API_KEY = "sk_test_mini_project_hardcoded_key_88421"


def hash_secret(value: str) -> str:
    # Issue 1 (CWE-327): Weak MD5 hash
    hasher = hashlib.md5()
    hasher.update(value.encode("utf-8"))
    return hasher.hexdigest()


def find_account(username: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # Issue 2 (CWE-89): SQL injection via f-string
    query = f"SELECT id, username, email FROM accounts WHERE username = '{username}'"
    cur.execute(query)
    result = cur.fetchone()
    conn.close()
    return result, ADMIN_API_KEY
