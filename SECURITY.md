# Security policy

The Intel Bridge holds API credentials for two security products and writes to
a ZIA URL category that blocks traffic, so a bug in it can expose a secret or
change what a tenant blocks. Reports are welcome.

## Reporting a vulnerability

Report it privately through GitHub:
<https://github.com/rohan-zscaler/zscaler-FalconX-integration/security/advisories/new>.
Don't open a public issue or pull request for it.

Include what you can of: the release or commit (`python3 intelbridge --version`,
or `git describe --tags`), the steps or input that show the problem, and what
an attacker could do with it. Don't send a `config.ini`, a token or a log
file: a log can hold a session cookie or a URL with a secret in it. Quote the
lines that matter with the values masked.

You should hear back within 7 days. A confirmed problem gets a fix in a new
release and a GitHub security advisory that credits the reporter, unless they
would rather not be named. Please allow up to 90 days before publishing the
details, or less once the fix is released.

Problems in Zscaler's or CrowdStrike's own services or APIs belong with those
vendors, not here.

## Supported versions

Only the latest release gets security fixes. Upgrading is a `git fetch` and a
`git checkout` of the new tag; see README.md.

| Version                            | Supported |
| ---------------------------------- | --------- |
| Latest release (`v3.x.y`, highest) | Yes       |
| Anything older                     | No        |

## What the bridge does with secrets

- Credentials are read from `config.ini` in the working directory, and from
  nowhere else. The bridge never writes them anywhere: a value from
  `config.ini` is never logged, and a config error names the setting, not its
  value. HTTP debug logging redacts tokens, passwords and secrets in URLs,
  headers and bodies.
- `logs/` and `state/` are created readable by the bridge's own user only.
- Each run signs in to ZIA on its own; with legacy sign-in it logs out when
  it can (a run that stops on another admin's pending changes leaves its
  session to expire; see README.md). `state/` keeps the run lock, the run's
  bookkeeping and the URL lookup cache, never a credential or a session.
- The ZIA admin or ZIdentity API client the bridge uses should have only what
  it needs (edit URL categories, activate changes) and be used by nothing
  else. The Falcon API client needs only read permission for Indicators
  (Falcon Intel).

## What the repository does

- Dependencies are pinned to exact versions in `requirements.txt` and
  `requirements-dev.txt`. Every pull request runs `pip-audit` on both files;
  Dependabot proposes updates weekly.
- GitHub Actions are pinned to commit SHAs. CodeQL, secret scanning and push
  protection are on. `main` is protected: all checks must pass, with no
  exception for administrators.
- Lint includes bandit's rules (`ruff check`, `S` rules), and the weekly
  mutation check keeps the tests honest.
