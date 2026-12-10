# CodeQL (CI only)

**What it does:** GitHub's semantic code analysis. Builds a database of the code
and runs data-flow queries (for example request parameter -> SQL execute).

**Where:** the `codeql` job in [`.github/workflows/security.yml`](../../.github/workflows/security.yml),
language `python`, query suite `security-extended`. Results appear under
*Security -> Code scanning* in the GitHub repository.

**Gate:** the job saves its SARIF (uploaded as the `codeql-<sha>` artifact) and fails
if any result is in `app/secure/`, except rule + file pairs accepted in
[`scanners/codeql/triage.md`](../../scanners/codeql/triage.md).

**What it found:** in the first CI run, `py/full-ssrf` (critical) in
`app/secure/importer.py`, which no other tool here reported. The importer was changed
to fetch a URL rebuilt from the approved origin; the remaining `py/partial-ssrf` is
accepted and documented. On `app/vulnerable` it reports the expected flaws.

**Limits:** needs GitHub (free for public repositories; private repositories
need GitHub Advanced Security). Not run locally, so its results are not part of
`evidence/`; see the workflow runs and *Security -> Code scanning*.
