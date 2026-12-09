"""SWA-CONF-02 - Security headers and session cookie flags
(WSTG-CONF-07, WSTG-SESS-02, CWE-693, CWE-614, CWE-1004, CWE-1275)."""
import pytest

from conftest import Client


@pytest.fixture(scope="module")
def home():
    return Client().get("/login")


def test_content_security_policy(home):
    csp = home.headers.get("Content-Security-Policy", "")
    assert csp, "no Content-Security-Policy header"
    assert "object-src 'none'" in csp
    assert "frame-ancestors" in csp
    assert "unsafe-inline" not in csp


def test_hsts(home):
    hsts = home.headers.get("Strict-Transport-Security", "")
    assert "max-age=" in hsts, "no Strict-Transport-Security header"
    assert int(hsts.split("max-age=")[1].split(";")[0]) >= 31536000


def test_nosniff_and_framing(home):
    assert home.headers.get("X-Content-Type-Options", "").lower() == "nosniff"
    assert home.headers.get("X-Frame-Options", "").upper() in ("DENY", "SAMEORIGIN")


def test_session_cookie_flags():
    c = Client()
    r = c.login("alice")
    set_cookie = r.headers.get("Set-Cookie", "")
    assert set_cookie, "login did not set a session cookie"
    lower = set_cookie.lower()
    assert "; secure" in lower, "session cookie lacks Secure"
    assert "; httponly" in lower, "session cookie lacks HttpOnly"
    assert "samesite=lax" in lower or "samesite=strict" in lower, "session cookie lacks SameSite=Lax/Strict"


def test_served_over_https(base_url):
    assert base_url.startswith("https://"), "application served over plain HTTP"
