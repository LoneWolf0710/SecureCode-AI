"""Demo File 2: Python File & Session Processor (multiple security issues)."""
import os
import pickle

UPLOAD_ROOT = "/var/app/uploads"


def read_user_document(filename: str) -> str:
    # Issue 1 (CWE-22): Unvalidated path join allows directory traversal (../)
    target_path = os.path.join(UPLOAD_ROOT, filename)
    with open(target_path, "r", encoding="utf-8") as fh:
        return fh.read()


def load_cached_session(raw_bytes: bytes) -> dict:
    # Issue 2 (CWE-502): Unsafe pickle deserialization of untrusted bytes
    session_obj = pickle.loads(raw_bytes)
    return session_obj


def calculate_discount_rule(expression: str, total: float) -> float:
    # Issue 3 (CWE-94 / CWE-95): Arbitrary code execution via eval()
    discount = eval(expression)
    return max(0.0, total - float(discount))
