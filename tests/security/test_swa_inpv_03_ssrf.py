"""SWA-INPV-03 - SSRF in "import CSV from URL" (WSTG-INPV-19, CWE-918)."""
import os

import pytest

from conftest import LAB

LOOPBACK_URL = os.environ.get("SSRF_LOOPBACK_URL", "http://127.0.0.1:8000/healthz")
METADATA_URL = "http://169.254.169.254/latest/meta-data/"
INTERNAL_URL = os.environ.get("INTERNAL_URL", "http://internal:9000/")
DATASOURCE_URL = os.environ.get("DATASOURCE_URL", "http://datasource:8080/sample.csv" if LAB == "docker" else "")


def test_loopback_url_is_not_fetched(alice):
    r = alice.post_form("/import", {"url": LOOPBACK_URL})
    # The app's own /healthz returns {"status": "ok"}; the vulnerable importer
    # echoes it back in the error message.
    assert "&#34;status&#34;" not in r.text and '"status"' not in r.text, "server fetched a loopback URL and returned its content"


def test_metadata_address_is_rejected_without_connecting(alice):
    r = alice.post_form("/import", {"url": METADATA_URL})
    assert "not an approved data source" in r.text, "link-local metadata address was not rejected up front"


@pytest.mark.skipif(LAB != "docker", reason="internal service only exists in the docker compose lab")
def test_internal_service_is_not_reachable(alice):
    r = alice.post_form("/import", {"url": INTERNAL_URL})
    assert "FAKE-DEMO-INTERNAL-TOKEN" not in r.text, "internal-only token leaked through the importer"


@pytest.mark.skipif(not DATASOURCE_URL, reason="no approved data source configured")
def test_approved_source_still_imports(alice):
    r = alice.post_form("/import", {"url": DATASOURCE_URL})
    assert "temperature" in r.text and "Imported 3 rows" in r.text
