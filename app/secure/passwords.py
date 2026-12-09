"""Password hashing."""
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(password):
    # SWA-CRYP-01 fix: Werkzeug's default is scrypt (a memory-hard, deliberately
    # slow password hashing function) with a random 16-byte salt per password.
    # The stored string records the method and parameters, e.g.
    # "scrypt:32768:8:1$<salt>$<hash>", so they can be raised later.
    return generate_password_hash(password)


def verify_password(stored_hash, password):
    # Constant-time comparison is done inside check_password_hash.
    return check_password_hash(stored_hash, password)
