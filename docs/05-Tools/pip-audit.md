# pip-audit

**What it does:** checks Python dependencies against the PyPI advisory data
(OSV) and lists known vulnerabilities and fixed versions. Maintained by PyPA.

**Install:** `pip install pip-audit`

**Command used here:**

```bash
pip-audit -r app/vulnerable/requirements.txt --no-deps --disable-pip --desc on \
          -f json -o evidence/before/pip-audit/pip-audit.json
```

`--no-deps --disable-pip` audits the pinned list as written without installing
anything (all packages are pinned with `==`). Exit code is 1 when vulnerabilities
are found.

**Reading the output:** `dependencies[]` -> `name`, `version`, `vulns[]` with
`id` (PYSEC/GHSA), `aliases` (CVE), `fix_versions`, `description`.

**Limits:** only *published* advisories; does not know whether the vulnerable
function is actually called; no SARIF output (OSV-Scanner provides that).
With `--no-deps`, transitive dependencies are not audited; hash-pinned lock
files fix that and are listed in the checklist.
