# Vendored Semgrep rules

Copied unchanged from GitLab's `sast-rules`, so that a scan needs no login and no download.

| | |
|---|---|
| Source | https://gitlab.com/gitlab-org/security-products/sast-rules |
| Release | `v2.10.3` |
| Commit | `0b2d308160562fa28e2c6326f44bf03d3995c6e7` |
| Copied | the `.yml` files under `python/` and `javascript/` (79 files) |
| Licence | MIT, in each file's header and in [LICENSE](LICENSE) |

Not copied: `rules/gitlab` (GitLab Enterprise Edition licence), `rules/lgpl-cc` (Commons Clause),
`rules/lgpl` and the other languages. Semgrep's own registry rules are not used: their licence
does not allow redistributing them.

To update: copy the same folders from a newer release, change this table, and run
`make security`. Do not edit the rule files here; put project rules in `../project/`.
