# Encryption

This project uses age encryption to keep sensitive intermediate data off disk
in plaintext while converting between KeePass and Vaultwarden.

## What is encrypted

Sensitive temporary payloads written under `temp/` are stored as `.age`
artifacts. This includes:

- Vaultwarden JSON exports
- downloaded Vaultwarden attachments
- encrypted attachment filename manifests
- KeePass validation JSON
- KeePass XML used for Bitwarden CLI imports
- KeePass attachments staged for upload
- generated KeePass history archives

Temporary filenames are opaque where the original name may itself be sensitive.
Attachment names are retained inside encrypted metadata or passed to the target
through a sanitized handoff name.

## Per-run transfer identities

At the beginning of a run, the Rust application generates two post-quantum
age identities in memory with the `age` crate (`age::pq`, compatible with
`age-keygen -pq`; the legacy Python script still shells out to it). Classical
recipients are rejected rather than silently downgraded. The identities are
distinct, one for KeePass and one for
Vaultwarden. KeePass exports, attachment uploads, and history archives are
encrypted to Vaultwarden's recipient. Vaultwarden exports and attachment
downloads are encrypted to KeePass's recipient. Only the receiving identity can
decrypt that direction's artifacts; the sending identity cannot.

Both private identities:

- are held only in process memory
- are used natively in Rust; Python supplies them through anonymous stdin or FIFO streams
- are never written to `age-identity.txt` or another identity file
- are discarded when the process exits
- are intentionally not recoverable after the run

This design is appropriate because the encrypted artifacts are temporary. They
are not backups and are not intended to be decrypted after the run completes.

## External CLI handoffs

The Bitwarden CLI requires a path for KeePass XML imports and attachment
uploads. After an artifact's ciphertext signature is verified, the application
decrypts and authenticates it in memory and streams it to the CLI through a
named pipe.

Each pipe is created inside a random `0700` directory with `0600` permissions.
A named pipe has a filesystem name but stores no payload content on disk. The
pipe name is reduced to a safe basename so an attachment name cannot traverse
outside the staging directory. The pipe and its containing directory are
removed after the command finishes.

## Persistent config, signing keys, and logs

The app generates a separate config age identity on first launch and stores
it in macOS Keychain under service `org.mirrorvault.age`, account `config`.
It is reused across launches by both CLIs and never saved as a plaintext key
file. Keychain refusal or an unavailable existing identity stops the operation.
An encrypted config is never silently replaced with an empty config.

`config.json.age`, both P-256 signing-key files, and Python JSON-lines logs
are encrypted to this persistent recipient. Config JSON is parsed only in
memory. Create or replace config from JSON on stdin:

```bash
./target/release/mirrorvault --encrypt-config < sample.config.json
```

The checked-in sample contains placeholders only. Supply real credentials
through an in-memory producer, not a plaintext config editor or temporary file.
Plaintext config and legacy plaintext signing keys are rejected, not migrated
automatically. For existing plaintext files, use an in-memory age handoff and
handle their prior disk exposure separately; encrypting cannot erase old copies.

Without Keychain, `MIRRORVAULT_CONFIG_IDENTITY` can be supplied by an in-memory
secret provider. No key is generated into a regular file as a fallback.
**Follow-up:** provide portable OS-backed secure identity storage; Keychain
is currently the only automatically managed store.

The optional web interface passes config through stdin without creating a
config file. For live workflows it supplies a per-run age identity in the
child environment and uses an encrypted signing-key directory removed at the
end of the run, including failures. This allows container runs without Keychain
and does not change persistent CLI config storage.

Writes encrypt into an opaque owner-only ciphertext staging file, sync it, then
atomically replace the destination. Invalid config and failed encryption do
not replace the previous committed file. Python logs retain their records in
memory and persist encrypted snapshots, not plaintext JSON-lines append files.
Rust emits operational events to stderr and does not persist log files.

## Explicit boundaries

Final `.kdbx` backups (including their encrypted native construction) retain
KeePass encryption so they can be opened directly in KeePass. Ciphertext
signature sidecars are non-secret DER signatures, not age payloads; no
plaintext signatures over secrets are created. Source code, placeholder
templates, and build products are not credential-bearing application data.

This protects application-managed files, not OS swap, crash dumps, terminal
redirection, or caches independently maintained by external CLIs. Host and
external-tool protections remain necessary.

Exports are tamper-evident, not filesystem-immutable. The sender signs the
exact ciphertext generated in memory, not a reopened disk file, without needing
to decrypt using the receiver's identity. The receiver captures and verifies
the same ciphertext bytes before age authenticates and decrypts
the payload. Changing ciphertext or its signature fails closed. A holder of
the signing private key can still replace and re-sign data.

## Transport security

Vaultwarden URLs must use HTTPS. Before configuring or contacting Vaultwarden,
the application performs a TLS connection using the operating system's trusted
certificate authorities. Plain HTTP, malformed URLs, expired certificates, and
untrusted certificates are rejected.

The requested URL is also bound to Bitwarden CLI operations. After attempting
to configure the CLI, the application reads `bw status` and compares its
`serverUrl` with `vaultwarden_url`, allowing only insignificant normalization
such as a trailing slash or the default HTTPS port. Imports, exports, attachment
downloads, and attachment uploads stop if the URL is missing, cannot be
verified, or points to a different server. This prevents an existing CLI login
from silently sending secrets to, or reading secrets from, a stale server.

Attachment synchronization is a live mutation. `--bw-attachments --dry-run` is
rejected before configuration, KeePass access, or upload. Normal dry runs may
create encrypted validation artifacts, but do not write to Vaultwarden.

## Cleanup

Run-specific directories are removed when processing finishes. Cleanup reduces
residual encrypted artifacts, but confidentiality does not depend on cleanup:
temporary payload content is age-encrypted at rest and the per-run private
identity is not retained.

Age protects confidentiality and authenticates the encrypted payload during
decryption. The additional ciphertext-signing layer is documented in
[SIGNING.md](SIGNING.md).
