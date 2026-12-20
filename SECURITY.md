# Security policy

## Reporting a vulnerability

Please report it privately, through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue
or pull request for something that is not fixed yet.

Say what you did, what happened, what you expected, and the commit you used. A small script or
request that shows the problem helps most. Do not include real secrets or personal data.

This is an open-source project without a paid support or bounty programme, and it promises no
response time.

## In scope

The code in this repository: the backend services (API, guard and its policies, workers, MCP
gateway, investigator, approvals and executor, alerts, retention, audit), the console, the SDK,
the simulator, the Compose stack and the build and CI files.

Especially: reading or changing another tenant's data, deciding or executing without the right
role, getting round the guard or the gateway where `docs/THREAT_MODEL.md` says they hold, forging
a signature or token, changing the audit log undetected where an anchor covers it, server-side
request forgery, and secrets in logs, traces, alerts or the repository.

## Out of scope

- The gaps already listed in `docs/THREAT_MODEL.md` and `docs/REDTEAM.md`. A new way to use one
  with a worse effect is welcome.
- What an attacker with the host, the database superuser or the admin CLI can do.
- Denial of service by volume.
- Vulnerabilities in third-party software with no effect on HawkXDR. Report those to its
  maintainers.
- Testing against a deployment that is not yours.

## Supported versions

There are no releases yet. Only the latest commit on `main` is supported.
