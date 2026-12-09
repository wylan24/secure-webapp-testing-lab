# OSV-Scanner

**What it does:** Google's scanner for the OSV.dev vulnerability database. Reads
lock files and manifests for many ecosystems; outputs SARIF for code scanning.

**Install:** Docker image `ghcr.io/google/osv-scanner`, or binaries from GitHub releases.

**Command used here:**

```bash
docker run --rm -v "$PWD:/src" ghcr.io/google/osv-scanner:v2.7.1 \
  scan source -L /src/app/vulnerable/requirements.txt \
  --format sarif --output-file /src/evidence/before/osv-scanner/osv-scanner.sarif
```

**Reading the output:** JSON `results[].packages[]` -> `package.name/version`,
`vulnerabilities[]` (id, aliases), `groups[]` (with `max_severity` CVSS score).

**Limits:** same as pip-audit (published advisories only, no reachability in
this mode). Running two SCA tools shows how much their databases agree.
