# Security Review

## Summary

A security review previously found one high-severity issue: the CLI accepted
KeePass passwords and Vaultwarden API keys as command-line arguments. The
secret-bearing CLI options have been removed. Secrets must now come from the
age-encrypted configuration or the web interface's stdin handoff.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | ✅ FIXED | src/main.rs | CLI options | Secret-bearing `--password` and `--api-key` CLI options removed; secrets are read from encrypted configuration instead. | 9/10 |

## Finding 1: Secrets supplied through CLI arguments — fixed

The Rust CLI no longer defines `--password` or `--api-key`. KeePass passwords
and Vaultwarden API keys are read from the age-encrypted config, and the web
frontend continues to pass run configuration over stdin rather than argv.

**Verification:**

- `src/main.rs` resolves both values only from encrypted configuration.
- `tests/cli_parity.rs` checks that the CLI help no longer advertises either
  secret-bearing option.
- The direct CLI example in `README.md` no longer places a password in argv.
