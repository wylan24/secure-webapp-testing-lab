"""SWA-SUPP-01 - Outdated dependency with published advisories (CWE-1104, CWE-1395).

The full check is pip-audit / OSV-Scanner (see scripts/run-all.sh). This test is a
fast guard: it fails if requests is pinned below the oldest version that fixes
every advisory reported against 2.31.0 (2.33.0).
"""
import re

from packaging.version import Version

MINIMUM_SAFE = {"requests": Version("2.33.0")}


def test_pinned_versions_are_not_known_vulnerable(app_dir):
    pins = {}
    for line in (app_dir / "requirements.txt").read_text().splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)==([^\s;#]+)", line)
        if m:
            pins[m.group(1).lower()] = Version(m.group(2))
    for name, minimum in MINIMUM_SAFE.items():
        assert name in pins, f"{name} is not pinned"
        assert pins[name] >= minimum, f"{name}=={pins[name]} has published advisories; need >= {minimum}"
