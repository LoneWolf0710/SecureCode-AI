import sqlite3
import hashlib

def login_user(username, password):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    
    # FLAW 1 (CWE-89): SQL Injection via string formatting
    query = f"SELECT id, password_hash, role FROM accounts WHERE user = '{username}' AND active = 1"
    cur.execute(query)
    user_record = cur.fetchone()
    
    if not user_record:
        return None
        
    # FLAW 2 (CWE-327): Use of broken MD5 cryptographic hash
    hasher = hashlib.md5()
    hasher.update(password.encode("utf-8"))
    password_hash = hasher.hexdigest()
    
    if user_record[1] == password_hash:
        return {"id": user_record[0], "role": user_record[2]}
    return None
