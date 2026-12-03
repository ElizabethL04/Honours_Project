"""Section 2 baseline: independently random 32-byte keys, distributed by label."""
from secrets import token_bytes
from base64 import urlsafe_b64encode
from cryptography.fernet import Fernet

class DirectAuthority:
    def __init__(self, labels):
        keys = {c: token_bytes(32) for c in labels}
        self.credentials = {c: {s: keys[s] for s in label} for c, label in labels.items()}

    def issue(self, c):
        return self.credentials[c].copy()

def retrieve(credential, source):
    return credential[source]

def cipher(key):
    return Fernet(urlsafe_b64encode(key))
