"""SWA-INPV-01 - SQL injection in note search (WSTG-INPV-05, CWE-89)."""
import re

UNION_PAYLOAD = "' UNION SELECT id, username, password_hash FROM users --"
TAUTOLOGY_PAYLOAD = "' OR 1=1 --"


def test_union_injection_does_not_leak_password_hashes(bob):
    r = bob.get("/search", params={"q": UNION_PAYLOAD})
    assert r.status_code == 200
    # In the vulnerable app the results table contains every username and its
    # 32-hex-character MD5 hash.
    assert "<td>admin</td>" not in r.text, "UNION payload returned rows from the users table"
    assert not re.search(r"<td>[0-9a-f]{32}</td>", r.text), "password hash returned in search results"


def test_tautology_does_not_return_other_users_notes(bob):
    r = bob.get("/search", params={"q": TAUTOLOGY_PAYLOAD})
    assert r.status_code == 200
    assert "FAKE-DEMO-PRIVATE-NOTE" not in r.text, "Bob's search returned Alice's private note"
    assert "FAKE-DEMO-ADMIN-NOTE" not in r.text, "Bob's search returned the admin's private note"
