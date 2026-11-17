# KeePassXC passkey import guard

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

All verification ran inside Docker. Python sources were compiled in the test
runner container, with the repository mounted read-only. The offline tests ran
from `/tmp` in that container so their generated logs and fixtures were not
written into the checkout:

```sh
for test_script in scripts/test_age_temp_encryption.py \
  scripts/test_security_controls.py scripts/test_vaultwarden_export_cleanup.py \
  scripts/test_vaultwarden_keepass_groups.py scripts/tests/test_passkey_detection.py \
  scripts/tests/test_vaultwarden_to_keepass_preserves_existing.py; do
  PYTHONPATH=/workspace/scripts python3 "/workspace/$test_script"
done
```

All six offline test scripts passed in the container. Fixtures use synthetic
values and temporary directories. The real sync test also passed in Docker:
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

Support for a usable KeePassXC-to-Vaultwarden passkey conversion remains open.
It requires a verified import route and format mapping compatible with the
target Vaultwarden release. The import now stops safely when passkeys are
present; ordinary-login sync in both directions is verified against the
disposable container. The temporary test container, image, certificate volume,
and test CLI state are task-owned and will be removed after final verification.
