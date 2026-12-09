"""SWA-CONF-01 - Hard-coded secret key and debug mode (WSTG-CONF-02, WSTG-ERRH-01, CWE-798, CWE-489)."""
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

from conftest import BASE_URL, Client

# The fake secret that is hard-coded in app/vulnerable/app.py. An attacker who has
# read the source (public repo, leaked image, decompiled package) knows it.
LEAKED_SECRET = "FAKE-DEMO-SECRET-flask-session-key-0123456789abcdef"
ADMIN_USER_ID = 3


def _forge_session(data):
    app = Flask("forge")
    app.secret_key = LEAKED_SECRET
    return SecureCookieSessionInterface().get_signing_serializer(app).dumps(data)


def test_session_cannot_be_forged_with_leaked_secret():
    c = Client()
    forged = _forge_session({"user_id": ADMIN_USER_ID})
    host = BASE_URL.split("://", 1)[1].split(":")[0]
    for name in ("session", "__Host-session"):
        c.s.cookies.set(name, forged, domain=host, path="/")
    page = c.get("/").text
    assert "Log out (admin)" not in page, "forged cookie signed with the hard-coded secret logged us in as admin"


def test_errors_do_not_show_debugger_or_traceback(alice):
    # An invalid URL makes the HTTP library raise an exception inside the import.
    r = alice.post_form("/import", {"url": "http://[invalid"})
    body = r.text
    assert "Traceback" not in body, "stack trace shown to the user"
    assert "Werkzeug Debugger" not in body and "__debugger__" not in body, "interactive debugger exposed"
    assert "site-packages" not in body, "server file paths shown to the user"
