"""SWA-CRYP-01 - Unsalted MD5 password hashes (WSTG-CRYP-04, CWE-916, CWE-759).

White-box test: password storage cannot be observed over HTTP, so this imports
the target app's passwords.py directly.
"""
import hashlib
import importlib.util
import re
import time

import pytest


@pytest.fixture(scope="module")
def passwords(app_dir):
    spec = importlib.util.spec_from_file_location("target_passwords", app_dir / "passwords.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_hash_is_not_plain_md5(passwords):
    pw = "correct horse battery staple"
    stored = passwords.hash_password(pw)
    assert stored != hashlib.md5(pw.encode()).hexdigest(), "password stored as plain MD5"
    assert not re.fullmatch(r"[0-9a-f]{32}", stored), "hash looks like unsalted MD5"


def test_hash_is_salted(passwords):
    pw = "same-password"
    assert passwords.hash_password(pw) != passwords.hash_password(pw), "equal passwords give equal hashes (no salt)"


def test_hash_is_deliberately_slow(passwords):
    start = time.perf_counter()
    passwords.hash_password("timing-check")
    elapsed = time.perf_counter() - start
    # MD5 takes microseconds. A password hashing function (scrypt, Argon2, bcrypt,
    # PBKDF2 with a high iteration count) takes tens of milliseconds by design.
    assert elapsed > 0.01, f"hashing took {elapsed * 1000:.3f} ms - too fast to resist brute force"


def test_verify_still_works(passwords):
    stored = passwords.hash_password("alice-password-1")
    assert passwords.verify_password(stored, "alice-password-1")
    assert not passwords.verify_password(stored, "wrong")
