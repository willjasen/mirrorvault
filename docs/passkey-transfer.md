# Passkey transfer

## Supported representation

KeePassXC stores passkeys in protected `KPEX_PASSKEY_*` entry attributes. The
verified mapping uses the KeePassXC `.passkey` fields and the native Bitwarden
JSON `login.fido2Credentials` representation:

| Authentication-critical field | KeePassXC | Vaultwarden/Bitwarden |
| --- | --- | --- |
| Credential ID | `KPEX_PASSKEY_CREDENTIAL_ID` | `credentialId` |
| Relying-party ID | `KPEX_PASSKEY_RELYING_PARTY` | `rpId` |
| User handle | `KPEX_PASSKEY_USER_HANDLE` | `userHandle` |
| Username | `KPEX_PASSKEY_USERNAME` | `userName` |
| Private key | `KPEX_PASSKEY_PRIVATE_KEY_PEM` | `keyValue` |
| Key type/algorithm/curve | P-256 ECDSA defaults | `keyType`, `keyAlgorithm`, `keyCurve` |
| Counter and display metadata | additional `KPEX_PASSKEY_*` fields | `counter`, `rpName`, `userDisplayName`, `discoverable`, `creationDate` |

The private key is a PKCS#8 PEM object in KeePassXC and base64url/base64 DER
`keyValue` in Bitwarden JSON. The implementation accepts only `public-key`,
`ECDSA`, `P-256`, and P-256 OID-bearing PKCS#8 keys.

## Transfer routes

KeePassXC-to-Vaultwarden uses an encrypted in-memory Bitwarden JSON document,
handed to the unlocked Bitwarden CLI through an owner-only FIFO using the
`bitwardenjson` import format. Vaultwarden-to-KeePass uses `bw export --format
json`, decrypts and verifies it only in memory, and writes only a timestamped
encrypted KDBX backup.

The test matrix currently supports passkey-only databases in the
KeePassXC-to-Vaultwarden direction. A mixed database containing ordinary entries
and passkeys is rejected without partial import. Unsupported algorithms,
incomplete credentials, and malformed P-256 key material are rejected explicitly.

## Tested versions

The disposable Docker round trip uses Vaultwarden 1.35.0 and Bitwarden CLI
2025.12.0. It also uses KeePassXC CLI/keepassxc from the Debian test image.
These versions are pinned by `tests/docker/Dockerfile` and
`tests/docker/compose.yml`.

## Run

```sh
scripts/test_docker_roundtrip
```

The Docker environment uses loopback HTTPS, generated test-only credentials,
tmpfs storage, and no external network. Run the direct Rust live test with:

```sh
VAULTWARDEN_TEST_URL=https://localhost:8443 \
BW_SESSION="$BW_SESSION" BW_CLI=bw \
cargo test --test live_round_trip -- --ignored --nocapture
```

No passkey export, private key, credential metadata, or plaintext Vaultwarden
export is written to disk. Unsupported credentials retain the source database
and do not produce a successful migration result.
