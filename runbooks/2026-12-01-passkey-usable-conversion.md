# KeePassXC passkey usable conversion

## Objective and initial state

Convert supported KeePassXC `KPEX_PASSKEY_*` entries into native Vaultwarden
passkey fields while retaining safe refusal for formats that cannot be mapped.
Work is isolated in `codex/passkey-usable-migration`, based on `main` at
`a813946`, in `../mirrorvault-passkey-usable`. Production Vaultwarden is out of
scope. Existing passkey guard and Docker test procedures are linked from the
[guard runbook](2026-11-16-keepass-passkey-import-guard.md) and
[Docker rerun runbook](2026-12-01-docker-sync-rerun.md).

## Format mapping and changes

KeePassXC stores credential IDs and user handles as WebAuthn base64url strings,
private key material as PKCS#8 PEM, and RP ID, username, and BE/BS flags as KPEX
attributes. Bitwarden's browser client treats its credential ID as a UUID and
converts it to exactly 16 WebAuthn bytes during assertion ([client conversion](https://github.com/bitwarden/clients/blob/main/libs/common/src/platform/services/fido2/fido2-client.service.ts), [UUID helpers](https://github.com/bitwarden/clients/blob/main/libs/common/src/platform/services/fido2/guid-utils.ts)). Therefore the converter can only map a 16-byte KPEX ID to a Bitwarden UUID and back. Current KeePassXC source declares 32-byte generated IDs ([BrowserPasskeys.h](https://github.com/keepassxreboot/keepassxc/blob/develop/src/browser/BrowserPasskeys.h)), which cannot be represented in
Bitwarden's UUID format without changing the relying party's registered
credential ID. Bitwarden assertions set backup eligibility and backup state
to true ([authenticator implementation](https://github.com/bitwarden/clients/blob/main/libs/common/src/platform/services/fido2/fido2-authenticator.service.ts)), so conversion also rejects KPEX credentials explicitly marked backup-ineligible.

The importer validates supported records, excludes passkey-bearing KeePass XML
entries from the generic KeePass import, and imports those entries as Bitwarden
JSON logins containing `fido2Credentials`, preserving ordinary login fields
from the same KeePass entry. Only 16-byte IDs with P-256 ECDSA keys that are
backup-eligible are mapped. Incomplete, malformed, 32-byte, PRF-bearing,
backup-ineligible, and other-key-type records fail
before any Vaultwarden writes with a secret-free error. The reverse backup maps
Vaultwarden UUIDs back to KPEX base64url IDs and restores protected private key
and user handle fields.

## Environment and verification

All verification runs in OrbStack Docker. The disposable Vaultwarden has a
loopback-only published TLS port, a temporary test certificate volume, and
`/data` on tmpfs. Test accounts and KDBX passwords are random and held in
process memory. No production URL or credentials are used.

Offline test output and Vaultwarden request logs are saved in ignored `logs/`
files. The integration test checks native passkey fields, ID translation, and
a synthetic WebAuthn assertion signature, then verifies reverse backup into
empty and populated KeePass databases without changing their sources.

## Actions and verification

The Docker integration passes for a synthetic 16-byte credential: both the
ordinary login and native passkey are imported, the stored private key signs an
assertion, and Vaultwarden-to-KeePass restores KPEX fields in an independent
backup. Empty and populated destination databases remain unchanged. Offline
tests pass, including rejection of 32-byte IDs, PRF entries, and
backup-ineligible records before any Vaultwarden changes.

## Final state and follow-up

The conversion works for 16-byte UUID-compatible credentials. Standard
KeePassXC-generated IDs are currently 32 bytes, so those passkeys still cannot
be made usable in Bitwarden/Vaultwarden and are rejected safely. GitHub issue
#3 remains open pending a compatible provider workflow or upstream format
support. The synthetic assertion confirms key conversion and signature
compatibility, but the test did not invoke a live browser/extension ceremony
against a relying party.
