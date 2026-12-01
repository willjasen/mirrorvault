# Docker sync test rerun

## Objective and initial state

Rerun the passkey and bidirectional sync test suite in local OrbStack Docker,
with detailed logs that identify synthetic entries without recording secret
fields. Work is on `codex/passkey-migration`, based on the existing
[passkey import guard runbook](2026-11-16-keepass-passkey-import-guard.md).
Production Vaultwarden must not be contacted.

## Environment

- Docker CLI uses the local OrbStack socket.
- Test runner and Vaultwarden server are disposable containers.
- Vaultwarden publishes only on loopback and stores `/data` on tmpfs.
- KeePass fixtures use random high-entropy passwords held in process memory.
- Repository source is mounted read-only in test containers. Sanitized logs are
  written under ignored `logs/` in the task worktree.

## Actions and verification

Built a disposable Docker runner with Python, KeePassXC CLI, age 1.3.2,
Bitwarden CLI 2026.10.1, and a headless browser. A fresh Vaultwarden 1.37.5
container used a loopback-only published port and tmpfs `/data`; its TLS test
certificate lived in a temporary Docker volume. The worktree was mounted
read-only in both test containers. Only sanitized output was saved under
ignored `logs/`.

Python compilation passed in Docker. All six offline scripts passed:

- age temporary encryption
- security controls
- Vaultwarden export cleanup
- Vaultwarden KeePass group mapping, including null `collectionIds`
- passkey detection and fail-closed imports
- reverse backup preservation for empty and populated KeePass files

The live round trip passed in Docker. `Synthetic KeePass login` was imported
from KeePass and verified in Vaultwarden. A reverse backup from an empty
KeePass database contained that entry. A reverse backup from a populated
database also contained it, while `KeePass-only sentinel` remained in the
original database byte-for-byte unchanged. The test generated unique random
high-entropy KDBX passwords in memory. Logs omit usernames, passwords, tokens,
and account identifiers.

Detailed test output:

- `logs/docker-offline-tests-20261201.log`
- `logs/docker-roundtrip-tests-20261201.log`
- `logs/docker-vaultwarden-sync-20261201.log` (sanitized request/response lines)

Production Vaultwarden was not contacted. Temporary test containers, test
certificate volume, and the runner image are removed after verification.

## Final state

Verification is complete. The ignored logs remain available in the task
worktree; generated KeePass files and temporary staging were removed by the
test harness and container teardown.
