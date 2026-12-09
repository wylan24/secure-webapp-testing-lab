"""SWA-ATHZ-01 - IDOR on /notes/<id> (WSTG-ATHZ-04, CWE-639)."""
import re

import pytest


@pytest.fixture
def alice_note(alice, marker):
    """Alice creates a private note; return its id."""
    alice.post_form("/notes/new", {"title": f"private {marker}", "body": f"secret body {marker}"})
    m = re.search(r'href="/notes/(\d+)">private ' + marker, alice.get("/").text)
    assert m, "could not create Alice's note"
    return int(m.group(1)), marker


def test_other_user_cannot_read_note(bob, alice_note):
    note_id, marker = alice_note
    r = bob.get(f"/notes/{note_id}")
    assert f"secret body {marker}" not in r.text, "Bob read Alice's private note"
    assert r.status_code in (403, 404)


def test_other_user_cannot_edit_note(alice, bob, alice_note):
    note_id, marker = alice_note
    # Bob uses a CSRF token from a page he can legitimately load, so this test
    # checks authorisation, not CSRF.
    bob.post_form(
        f"/notes/{note_id}/edit",
        {"title": "hacked by bob", "body": "hacked by bob"},
        form_path="/notes/new",
    )
    r = alice.get(f"/notes/{note_id}")
    assert "hacked by bob" not in r.text, "Bob overwrote Alice's note"
    assert f"secret body {marker}" in r.text
