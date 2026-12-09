"""Password hashing."""
import hashlib


def hash_password(password):
    # SWA-CRYP-01: unsalted, fast MD5. Identical passwords give identical hashes
    # and the hash can be cracked with lookup tables or a GPU in seconds.
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(stored_hash, password):
    return stored_hash == hashlib.md5(password.encode()).hexdigest()
