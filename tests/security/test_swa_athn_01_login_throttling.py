"""SWA-ATHN-01 - No login throttling (WSTG-ATHN-03, CWE-307)."""
from conftest import Client


def test_repeated_failed_logins_are_throttled(marker):
    # Register a throwaway account so the test never locks out alice/bob/admin.
    c = Client()
    username, password = f"user{marker}", f"pw-{marker}-ok"
    c.post_form("/register", {"username": username, "password": password})

    codes = [c.login(username, "wrong-password").status_code for _ in range(10)]
    assert 429 in codes, f"10 wrong passwords in a row were never throttled: {codes}"


def test_correct_login_still_works(marker):
    c = Client()
    username, password = f"ok{marker}", f"pw-{marker}-ok"
    c.post_form("/register", {"username": username, "password": password})
    assert c.login(username, password).status_code == 302
