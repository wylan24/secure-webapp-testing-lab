"""Fetch a CSV file from a URL and parse it into (name, value) rows."""
import csv
import io
import ipaddress
import os
import socket
from urllib.parse import quote, urlsplit

import requests

MAX_BYTES = 1_000_000
DEFAULT_PORTS = {"http": 80, "https": 443}


class ImportFailed(Exception):
    """Raised when the URL cannot be imported. The message is shown to the user."""


def allowed_origins():
    """Approved data sources, e.g. IMPORT_ALLOWED_ORIGINS="http://datasource:8080".

    Returns {(scheme, host, port): "scheme://host:port"}. The value is built from the
    administrator's setting, never from user input.
    """
    origins = {}
    for item in os.environ.get("IMPORT_ALLOWED_ORIGINS", "").split(","):
        item = item.strip()
        if item:
            p = urlsplit(item)
            scheme, host = p.scheme.lower(), (p.hostname or "").lower()
            port = p.port or DEFAULT_PORTS.get(scheme)
            origins[(scheme, host, port)] = f"{scheme}://{host}:{port}"
    return origins


def _is_forbidden_address(ip):
    # Never connect to loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16,
    # which includes cloud metadata at 169.254.169.254), unspecified, multicast or
    # reserved addresses, even if an allowlisted name starts resolving to one.
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved


def validate_url(url):
    # SWA-INPV-03 fix, step 1: allowlist. Only scheme + host + port combinations
    # that an administrator approved can be fetched. No user:password@ part.
    try:
        parts = urlsplit(url)
        port = parts.port or DEFAULT_PORTS.get(parts.scheme.lower())
    except ValueError as exc:
        raise ImportFailed("That is not a valid URL.") from exc
    host = (parts.hostname or "").lower()
    origin = allowed_origins().get((parts.scheme.lower(), host, port))
    if parts.username or parts.password or origin is None:
        raise ImportFailed("This URL is not an approved data source.")

    # Step 2: resolve the name and check every address it resolves to.
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ImportFailed("Could not fetch the URL.") from exc
    for info in infos:
        if _is_forbidden_address(ipaddress.ip_address(info[4][0])):
            raise ImportFailed("This URL is not an approved data source.")

    # Step 3: build the URL that is fetched from the approved origin (admin
    # setting) plus the user's path and query, re-encoded. The user's own string
    # is never passed to the HTTP library, so a parser difference between
    # urlsplit() and the HTTP library cannot change the host that is contacted.
    path = quote(parts.path or "/", safe="/-._~%")
    query = quote(parts.query, safe="=&-._~%")
    return origin + path + (f"?{query}" if query else "")


def fetch(url):
    safe_url = validate_url(url)
    try:
        # Step 4: no redirects (a redirect could point to an internal address),
        # short timeouts, and a size cap.
        with requests.get(safe_url, timeout=(3, 5), allow_redirects=False, stream=True) as resp:
            if resp.is_redirect or resp.status_code != 200:
                raise ImportFailed("Could not fetch the URL.")
            data = b""
            for chunk in resp.iter_content(64 * 1024):
                data += chunk
                if len(data) > MAX_BYTES:
                    raise ImportFailed("The file is too large.")
    except requests.RequestException as exc:
        raise ImportFailed("Could not fetch the URL.") from exc
    return data.decode("utf-8", errors="replace")


def parse_csv(text):
    rows = []
    for record in csv.DictReader(io.StringIO(text)):
        if "name" not in record or "value" not in record:
            # Step 5: do not echo the fetched content back to the user.
            raise ImportFailed("CSV must have 'name' and 'value' columns.")
        rows.append((record["name"], record["value"]))
    return rows
