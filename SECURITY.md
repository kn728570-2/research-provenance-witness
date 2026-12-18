# Owner setup and token safety

None of this is done by the code. Each step is the repository owner's.

## Before the first run

1. **Ledger token.** Create a fine-grained personal access token from the
   account that owns the ledger: repository access limited to
   `research-evidence-ledger` only, permission **Contents: read-only**, 90-day
   expiry. Never point it at a research repository.
2. **Environment.** In this repository: Settings, Environments, create
   `witness`. Add a required reviewer (yourself), restrict deployment
   branches to `main`, and add the token as environment secret
   `LEDGER_READ_TOKEN`. Do not create it as a repository secret.
3. **Actions settings.** Default workflow token permissions: read-only.
   Require approval for workflows from outside collaborators. Do not allow
   Actions to create or approve pull requests.
4. **Repository settings.** Secret scanning and push protection on. No other
   collaborators. Protect `main` (no force-push, no deletion).
5. **Visibility.** Make this repository public only after reading every
   file in it.

## Why this is safe in a public repository

- Visitors and forks cannot read secrets; fork pull requests never get them.
- The only trigger is `workflow_dispatch`, which needs write access.
- The token is released only to the `witness` environment, only from `main`,
  only after reviewer approval, and only into one step's environment.
- Dispatch input reaches the shell only as an environment variable; a test
  proves a hostile value is never executed.
- Every action is pinned to a full commit SHA, and checkout keeps no
  credentials.
- The ledger holds only salted digests, so even a leaked token exposes
  nothing descriptive.

## Rotation

Create the new token first, replace `LEDGER_READ_TOKEN` in the `witness`
environment, run the witness once, then revoke the old token. Repeat before
each expiry.

## Logs

GitHub masks the exact secret value in logs, not encoded or transformed
forms. No step prints or transforms the token; keep it that way.

## Reporting a problem

Open a private security advisory on this repository.
