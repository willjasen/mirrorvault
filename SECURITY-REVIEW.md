# Security Review

## Summary

A security review found 1 issue in the existing repository.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟠 HIGH | scripts/mirror_keepass_to_vaultwarden.py | 1439, 1444 | KeePass passwords and Vaultwarden API keys are accepted as command-line arguments, exposing secrets in process listings and shell history. | 9/10 |

## Finding 1: Secrets supplied through command-line arguments

**Location:** `scripts/mirror_keepass_to_vaultwarden.py:1439,1444`

The CLI defines `--password` and `--api-key` arguments whose values are visible in process listings and can be written to shell history. The README's example also demonstrates embedding both secrets directly in a shell command.

**Evidence:**

- `--password` is declared at `scripts/mirror_keepass_to_vaultwarden.py:1439`.
- `--api-key` is declared at `scripts/mirror_keepass_to_vaultwarden.py:1444`.
- The README example passes both values on the command line at `README.md:109,112`.

**Remediation:**

Avoid accepting secrets in `argv`. Prefer secure interactive prompts or the existing owner-only config-file mechanism, and remove README examples that put secrets directly in shell commands.
