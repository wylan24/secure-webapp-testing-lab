# CodeQL (CI only)

**What it does:** GitHub's semantic code analysis. Builds a database of the code
and runs data-flow queries (for example request parameter -> SQL execute).

**Where:** the `codeql` job in [`.github/workflows/security.yml`](../../.github/workflows/security.yml),
language `python`, query suite `security-extended`. Results appear under
*Security -> Code scanning* in the GitHub repository.

**Limits:** needs GitHub (free for public repositories; private repositories
need GitHub Advanced Security). Not run locally, so its results are not part of
`evidence/`.
