# Security scanning

```bash
make security
```

This runs the same scanners, at the same pinned versions, as the CI workflow
(`.github/workflows/security.yml`), then the gate. It needs Docker, `make` and Python 3.12 or
later. It needs no account, token or payment, and sends none of the code anywhere.

| Command | Scans | CI job |
|---|---|---|
| `make security-secrets` | the whole history | `secrets` |
| `make security-sast` | the code and the Compose files | `sast` |
| `make security-deps` | lockfiles, Dockerfiles, the two images, SBOMs | `dependencies-and-images` |
| `make security` | all of them, with one verdict | |

The workflow runs on pull requests, on pushes to `main` and weekly. Reports and SBOMs are in
`.security/reports` locally and are uploaded as artifacts in CI.

**It scans what git holds**: tracked and staged files, and the history; the secret scan reads
what is staged as one more commit. Unstaged changes and untracked files are not scanned
(`git add` them first), and `.env` files are never read. It refuses to run if git tracks one.

The first run downloads about 2 GB of scanner images, and Trivy's two vulnerability databases
into the Docker volume `hawkxdr-trivy-cache` (about 2 GB).

## What runs, and what it does not cover

The images are pinned by version and digest in `security/compose.yml`. Scanners get no network
and no Docker socket. The network is used to pull images, download Trivy's databases and build
the two images.

| Scanner | Covers | Does **not** cover |
|---|---|---|
| **gitleaks** 8.30.1 | Secrets of known shapes in every commit reachable from a branch, remote branch, tag or `HEAD`, including what was typed while resolving a merge | A password or key with no recognisable shape. Its default rules skip lockfiles, images, fonts, office and PDF files, and `node_modules`. Stashes. It does not check whether a secret still works |
| **Semgrep** 1.190.0 | Code patterns in `backend/src`, `sdk`, `simulator` and `console/src` (79 GitLab MIT rules, `security/semgrep/gitlab/SOURCE.md`); five project rules for Compose files | Data flow across functions or files. The Python rules largely repeat ruff's `S` checks. There are 11 JavaScript and TypeScript rules and none for React. Tests under `backend/tests`, `deploy/` Python, `migrations/`, `evals/`, `examples/` |
| **Trivy** 0.77.0, dependencies | Published advisories for `backend/uv.lock` and `console/package-lock.json` (development dependencies too) and for the packages in both images | `sdk/` and `simulator/` have no lockfile of their own. Unpublished problems |
| **Trivy** 0.77.0, config | `backend/Dockerfile`, `console/Dockerfile` | **Compose files**: Trivy has no checks for them, which is why there are Semgrep rules |
| **Syft** 1.58.0 | An SPDX list of what is in each image | It lists; it judges nothing |

Also not scanned: the third-party images Compose runs (Postgres, Redis, OPA, Jaeger, and the
optional Prometheus and Grafana; Dependabot proposes new tags for all of them), the OPA
policies beyond `make policy`, and the running system.

**nginx in the console image is not checked by Trivy.** The official `nginx` image installs nginx
from nginx.org's packages, which Debian's advisories do not describe. Watch
<https://nginx.org/en/security_advisories.html>; Dependabot proposes new image tags.

The Compose rules read the short port syntax (`"127.0.0.1:8000:8000"`), not the long mapping.

## The gate

A finding **fails** the run when it is:

- a secret (any), or
- HIGH or CRITICAL **with a fix available**,

and no entry in `security/ignores.toml` covers it. The run also fails on an entry that is
incomplete, expired, more than 180 days ahead or covers nothing; on a report that is missing,
empty or did not cover what it should; and on a `trivy:ignore` comment. Inline `nosemgrep` and
`gitleaks:allow` comments are switched off.

Findings below HIGH, and findings with **no fix**, do not fail. They are counted in the summary and
listed in full in the reports. A new advisory can turn `main` red without any change to the code:
the databases are always the latest.

## Reading a finding

```
FAIL: 1 problems
  not ignored: trivy HIGH CVE-2026-0000 (some-package) in image:api
```

Scanner, severity, rule or advisory, package, place. For a secret: path, line and commit. The
detail is in `.security/reports/<scanner>*.json`; for Trivy, `FixedVersion` says what to upgrade
to, and `trivy-image-*.json` says which layer holds the package.

- **A dependency or image package**: upgrade it, run the tests.
- **Code**: fix it. If it cannot be reached by an attacker, say why in an entry.
- **A real secret**: **revoke or rotate it first.** Removing it from the latest commit does not
  remove it from history, and an ignore entry is not a fix.

## Adding an ignore

Add an entry to `security/ignores.toml`, `git add` it, and run `make security` again.

```toml
[[ignore]]
scanner = "trivy"                 # gitleaks, semgrep or trivy
rule = "CVE-2026-0000"
path = "image:api"                # or image:console, a lockfile, a Dockerfile
package = "some-package"          # trivy, for a vulnerability
reason = "Why this is acceptable, so that someone else can check it."
owner = "your-github-name"
expires = 2027-03-31              # at most 180 days ahead
```

An entry never covers a whole file:

- **semgrep**: `code` holds the exact source lines of the finding. Change them and it returns.
- **gitleaks**: either `line_pattern`, a regular expression that the whole line must match
  (`^...$`), or `fingerprints`, the `Fingerprint` values from `gitleaks.json`. A fingerprint
  names one finding of one commit, so take it after committing.
- **trivy**: `package`, plus one entry for each place (lockfile or image).

When an entry expires, decide again: fix it, or renew it with a reason that is still true.

## Changing the scanners

Versions and digests are in `security/compose.yml`; Dependabot proposes updates a week after a
release. A newer scanner can find more: the gate then fails until each new finding is fixed or
listed. The project rules have tests (`security/semgrep/project-tests/`), run before every code
scan; the gate's own tests are `backend/tests/test_security_gate.py`.
