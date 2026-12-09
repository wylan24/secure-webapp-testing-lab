"""Fetch a CSV file from a URL and parse it into (name, value) rows."""
import csv
import io

import requests

MAX_BYTES = 1_000_000


class ImportFailed(Exception):
    """Raised when the URL cannot be imported. The message is shown to the user."""


def fetch(url):
    # SWA-INPV-03: the server fetches any URL the user gives it: any scheme
    # requests supports, any host (127.0.0.1, internal services, cloud metadata
    # at 169.254.169.254), and it follows redirects to such hosts.
    resp = requests.get(url, timeout=5)
    return resp.text[:MAX_BYTES]


def parse_csv(text):
    rows = []
    for record in csv.DictReader(io.StringIO(text)):
        if "name" not in record or "value" not in record:
            raise ImportFailed("CSV must have 'name' and 'value' columns. Got: " + text[:500])
        rows.append((record["name"], record["value"]))
    return rows
