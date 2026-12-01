# Local test logs

Generated test logs are ignored by Git and remain in this worktree for review.
The passkey conversion run produced:

- `docker-passkey-usable-offline-20261201.log` — Python compilation and offline Docker test suite results.
- `docker-passkey-usable-roundtrip-20261201.log` — sanitized item names and passkey verification results from the disposable Vaultwarden round trip.
- `docker-vaultwarden-passkey-20261201.log` — Vaultwarden request/response routes; notification access-token query strings are redacted.

No passwords, key material, user handles, credential IDs, or Vaultwarden export
contents are included in these logs.
