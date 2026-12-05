import pickle

def restore_session(raw_bytes):
    # FLAW 6 (CWE-502): Arbitrary code execution via untrusted pickle deserialization
    session_object = pickle.loads(raw_bytes)
    return session_object
