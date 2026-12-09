"""Shared fixtures for the security regression tests.

Every test here is written so that it FAILS against app/vulnerable and PASSES
against app/secure. Select the target with TARGET=vulnerable|secure.

Environment variables:
  TARGET              vulnerable (default) or secure
  BASE_URL            override the target URL (defaults: http://127.0.0.1:8001,
                      https://127.0.0.1:8002). Must be a local address.
  SSRF_LOOPBACK_URL   URL that is loopback *from the app's point of view*
                      (default http://127.0.0.1:8000/healthz = the app itself
                      inside its container)
  INTERNAL_URL        internal-only service (default http://internal:9000/);
                      the test is skipped when LAB != docker
  DATASOURCE_URL      approved CSV source (default http://datasource:8080/sample.csv
                      when LAB=docker); used to check the import still works
  LAB                 "docker" when the apps run under docker compose
"""
import os
import re
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TARGET = os.environ.get("TARGET", "vulnerable")
DEFAULT_URLS = {"vulnerable": "http://127.0.0.1:8001", "secure": "https://127.0.0.1:8002"}
BASE_URL = os.environ.get("BASE_URL", DEFAULT_URLS.get(TARGET, "")).rstrip("/")
LAB = os.environ.get("LAB", "")
REPO_ROOT = Path(__file__).resolve().parents[2]
APP_DIR = REPO_ROOT / "app" / TARGET

# Safety: these tests send attack payloads. Refuse to run against anything that is
# not on this machine or the local docker compose network.
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "vulnerable", "secure"}
if urlsplit(BASE_URL).hostname not in _LOCAL_HOSTS:
    raise pytest.UsageError(f"Refusing to test non-local target {BASE_URL!r}")

PASSWORDS = {"alice": "alice-password-1", "bob": "bob-password-1", "admin": "admin-password-1"}


class Client:
    """A browser-like HTTP client: keeps cookies, sends a same-origin Referer,
    and fills in the CSRF token when a form has one."""

    def __init__(self):
        self.s = requests.Session()
        self.s.verify = False  # self-signed certificate on the local secure app
        self.s.headers["Referer"] = BASE_URL + "/"
        self.username = None

    def get(self, path, **kw):
        return self.s.get(BASE_URL + path, timeout=15, **kw)

    def csrf_token(self, path):
        m = re.search(r'name="csrf_token" value="([^"]+)"', self.get(path).text)
        return m.group(1) if m else None

    def post_form(self, path, data, form_path=None, with_token=True, **kw):
        data = dict(data)
        if with_token:
            token = self.csrf_token(form_path or path)
            if token:
                data["csrf_token"] = token
        return self.s.post(BASE_URL + path, data=data, timeout=15, **kw)

    def login(self, username, password=None):
        r = self.post_form(
            "/login",
            {"username": username, "password": password or PASSWORDS[username]},
            allow_redirects=False,
        )
        if r.status_code == 302:
            self.username = username
        return r

    def session_cookie(self):
        for c in self.s.cookies:
            if c.name in ("session", "__Host-session"):
                return c
        return None


@pytest.fixture(scope="session")
def base_url():
    return BASE_URL


@pytest.fixture(scope="session")
def target():
    return TARGET


@pytest.fixture(scope="session")
def app_dir():
    return APP_DIR


@pytest.fixture
def anon():
    return Client()


def _logged_in(username):
    c = Client()
    r = c.login(username)
    assert r.status_code == 302, f"could not log in as {username}: HTTP {r.status_code}"
    return c


@pytest.fixture(scope="session")
def alice():
    return _logged_in("alice")


@pytest.fixture(scope="session")
def bob():
    return _logged_in("bob")


@pytest.fixture
def marker():
    return "swa" + uuid.uuid4().hex[:12]


def pytest_report_header(config):
    return f"security regression target: {TARGET} at {BASE_URL} (LAB={LAB or 'native'})"
