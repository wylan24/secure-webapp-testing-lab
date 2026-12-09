"""SWA-INPV-02 - Stored XSS in public comments (WSTG-INPV-02, CWE-79)."""


def test_comment_markup_is_escaped(alice, anon, marker):
    payload = f'<script>window.{marker}=1</script><img src=x onerror="window.{marker}=2">'
    alice.post_form("/comments", {"body": payload})

    page = anon.get("/comments").text  # any visitor, not only the author
    assert marker in page, "comment was not stored at all - test cannot judge escaping"
    assert f"<script>window.{marker}=1</script>" not in page, "raw <script> served to visitors"
    assert "<img src=x onerror=" not in page, "raw event-handler markup served to visitors"
    assert f"&lt;script&gt;window.{marker}=1&lt;/script&gt;" in page, "comment not HTML-escaped"
