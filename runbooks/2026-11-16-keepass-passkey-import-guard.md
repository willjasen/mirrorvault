# KeePassXC passkey import guard

> Historical record from the Python implementation. That implementation and
> its tests have been removed; the Rust CLI later added a verified P-256
> passkey import route. Current behavior and limitations are documented in
> [README](../README.md) and [passkey-transfer.md](../docs/passkey-transfer.md).

## Objective and initial state

Prevent KeePassXC passkey attributes from being silently imported as ordinary
Vaultwarden fields, add bidirectional sync regression coverage, and verify only
against a disposable local Vaultwarden. Work is isolated in branch
`codex/passkey-migration` and worktree `../mirrorvault-passkey-migration`; the
starting branch was clean at `c634305`. Production Vaultwarden was not used.

## Findings

KeePassXC stores passkeys using protected `KPEX_PASSKEY_*` custom attributes,
including private key material. The existing KeePass XML to Bitwarden CLI path
does not provide a documented, verified mapping from those fields into a usable
native Vaultwarden passkey. Creating a Bitwarden-shaped JSON object by guessing
field semantics would risk a credential that looks present but cannot
authenticate.

## Changes

- Added detection of KeePassXC passkey attributes during encrypted KDBX
  inspection.
- Added a fail-closed live import guard before age staging, CLI setup, network
  requests, or target writes. The warning reports a count only and excludes
  entry names and credential values.
- Added passkey counts to dry-run summaries.
- Added generated KDBX tests for complete and partial attributes, ordinary
  entries, error-value redaction, and pre-network/pre-staging rejection on both
  live import routes. Each fixture database receives its own random 256-bit
  password, held only in memory.
- Added reverse-sync preservation tests for an empty and a populated KeePass
  database. They verify existing bytes and entries stay unchanged and that a
  separate backup contains the Vaultwarden item.
- Documented the limitation and guard in the README.
- Fixed reverse-sync handling when a Vaultwarden item has `collectionIds: null`;
  the first real CLI integration run reproduced a `TypeError` on that response.
  A regression case now covers it.
- Added a real CLI round-trip test that imports a generated KeePass login into
  the disposable Vaultwarden and backs it up into both empty and populated
  KeePass destinations. Each generated database receives a different random
  high-entropy password held in process memory.

## Verification

All verification at the time ran inside Docker. The offline tests ran from
`/tmp` in the container so generated logs and fixtures were not written into
the checkout. Those Python test scripts have since been replaced by the Rust
test suite:

```sh
cargo test --locked
scripts/test_docker_roundtrip
```

The Rust offline suite and disposable Docker integration test cover the
corresponding supported behavior. Fixtures use synthetic values and temporary
directories. The real sync test also passed in Docker:
KeePass-to-Vaultwarden imported and verified the item through Bitwarden CLI;
Vaultwarden-to-KeePass created a distinct timestamped backup from both an empty
destination and a populated destination while preserving each original KDBX
byte-for-byte and retaining its existing entries. The isolated server was
Vaultwarden 1.37.5 on a loopback-only published port with data on tmpfs. A
containerized browser created the test account; Bitwarden CLI 2026.10.1,
KeePassXC CLI, Python, and the test script all ran in the Docker test runner.
The integration test rejects non-local target URLs. No production URL was
configured or contacted.

The first successful-direction integration pass exposed the null-collections
bug above; after the fix, the full bidirectional integration test passed.
Earlier account-enrollment attempts against the disposable server did not
complete, but a containerized web-vault enrollment subsequently succeeded.

## Remaining work

At the time of this run, support for KeePassXC-to-Vaultwarden passkey conversion
remained open. Later Rust work added a P-256 import mapping verified against the
disposable Vaultwarden integration environment. It does not establish that the
transferred passkey can authenticate to a real relying party.
