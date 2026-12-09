# Security regression tests (pytest + requests)

**What they do:** one test module per test case in [`tests/security/`](../../tests/security/).
Each security test sends the attack (SQLi payload, XSS comment, Bob editing Alice's
note, POST without CSRF token, SSRF to 127.0.0.1, forged session cookie...) and
asserts the *secure* behaviour. So every security test **fails on the vulnerable
app and passes on the secure app**. A few functional tests (login and import still
work) pass on both.

**Install:** `pip install -r tests/requirements.txt`

**Commands:**

```bash
# against the lab started with docker compose (from the host)
TARGET=vulnerable python -m pytest      # expected: failures
TARGET=secure python -m pytest          # expected: all pass

# as run-all.sh runs them (inside the compose network, so the SSRF tests can
# target the internal service)
docker run --rm --network swa-lab_lab -v "$PWD:/src" -w /src \
  -e TARGET=secure -e BASE_URL=https://secure:8000 -e LAB=docker swa-lab-tools:local \
  python -m pytest --junitxml=evidence/after/pytest/junit.xml
```

`conftest.py` refuses to run against any host other than `127.0.0.1`,
`localhost`, `vulnerable` or `secure`.

Two tests are white-box: password storage cannot be seen over HTTP, so
`test_swa_cryp_01` imports the target's `passwords.py`; `test_swa_supp_01`
reads `requirements.txt`.

**Limits:** they only test what someone thought of; they complement scanners and
review, they do not replace them.
