import os

BASE_STORAGE = "/var/app/storage"

def read_user_file(filename):
    # FLAW 5 (CWE-22): Path Traversal without containment validation
    target_path = os.path.join(BASE_STORAGE, filename)
    with open(target_path, "r", encoding="utf-8") as f:
        return f.read()
