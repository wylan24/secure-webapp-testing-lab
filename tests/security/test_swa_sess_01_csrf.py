"""SWA-SESS-01 - No CSRF protection (WSTG-SESS-05, CWE-352).

A cross-site form post carries the victim's cookies but cannot read the page,
so it cannot know the CSRF token. We simulate that by posting without a token
and with a foreign Referer / Origin.
"""

ATTACKER = "https://attacker.example"


def _cross_site_post(client, path, data):
    return client.s.post(
        client_base(client) + path,
        data=data,
        headers={"Referer": ATTACKER + "/csrf.html", "Origin": ATTACKER},
        allow_redirects=False,
        timeout=15,
    )


def client_base(client):
    return client.s.headers["Referer"].rstrip("/")


def test_comment_post_without_token_is_rejected(alice, anon, marker):
    r = _cross_site_post(alice, "/comments", {"body": f"posted by CSRF {marker}"})
    assert r.status_code in (400, 403), f"state-changing POST accepted without CSRF token (HTTP {r.status_code})"
    assert marker not in anon.get("/comments").text, "comment was stored by a forged request"


def test_note_create_without_token_is_rejected(alice, marker):
    r = _cross_site_post(alice, "/notes/new", {"title": f"csrf {marker}", "body": "x"})
    assert r.status_code in (400, 403)
    assert marker not in alice.get("/").text, "note was created by a forged request"
