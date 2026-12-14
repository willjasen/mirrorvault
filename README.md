# mirrorvault

## Rust CLI (primary entry point)

The Rust CLI is the primary entry point for the migrated workflows. Build and
run it with:

```bash
cargo build --release
./target/release/mirrorvault --help
```

The repository also includes a convenience launcher:

```bash
scripts/mirror_keepass_to_vaultwarden --help
```

The launcher builds and runs the Rust binary automatically. The Rust CLI
provides native KeePass database opening, dry-run summaries, native passkey
transfer with fail-closed validation, encrypted config loading, and the
supported Bitwarden CLI encrypted import route. It reads `global.mode`
(including the legacy aliases), allows `--vaultwarden-to-keepass` to override
it, resolves each configured database's paths and credentials independently,
and resolves organization names through the unlocked Bitwarden CLI when
needed. The Rust CLI is the only supported runtime. It supports KeePass-to-Vaultwarden
reports and `--bw-cli` imports, plus Vaultwarden-to-KeePass backups. Its
`--bw-attachments` mode preserves source attachments and KeePass history after
the current-item import. It uploads through the Bitwarden CLI's local
`bw serve` API over a private Unix socket, so filenames are sent as in-memory
metadata rather than exposed in temporary paths.

Rust `--bw-cli` serializes the opened database directly to KeePass XML in
memory; it does not require `keepassxc-cli`. It preserves nested group names
as folders and entry string fields, including custom and protected fields.
Bitwarden imports each entry as a login. KeePass history and binary attachments
are not part of this XML importer. Run `--bw-attachments` separately after
`--bw-cli`; it adds each source binary and a `keepass-history-N.json` archive
to its matched Vaultwarden item. History archives retain serialized KeePass
revision entries, including custom fields and historical attachments.
The attachment pass rejects missing or ambiguous item matches before making
Vaultwarden changes, and confirms that every uploaded filename matches the
requested name. The XML importer also omits group notes, tags,
Auto-Type settings, custom metadata, override URLs, icons/colors, expiration
state, and timestamps. The Rust serializer rejects unsupported group/entry
metadata it can detect, as well as empty field names, whitespace-only values,
and characters that cannot be represented in XML, before contacting the
Bitwarden CLI.

The Rust `--vaultwarden-to-keepass` workflow has synthetic and opt-in live
coverage, but still needs further security and reliability review before
production use. The retired Python synchronization CLI was removed because it
had no unique supported workflow. The optional Python browser interface is a
separate UI layer over the Rust CLI.

### Rust parity checks

Run `cargo test --locked` for synthetic CLI dry runs, passkey transfer/rejection,
FIFO handoffs, server-status checks, KeePass attachment/history extraction, and
reverse-backup tests using native Rust post-quantum age encryption and a mock
Bitwarden CLI. These exercise encrypted staging, cleanup, attachment recovery,
group mapping, and preservation of empty and populated existing KDBX files.

These mock tests are not a live bidirectional round trip. KeePass-to-Vaultwarden
attachments use the CLI local API with filenames sent in memory; no plaintext
attachment or filename is written to a temporary path.

### Opt-in Rust live round trip

Run the self-contained local Docker environment (Docker Engine/Desktop and
Compose are the only host requirements):

```bash
scripts/test_docker_roundtrip
```

The Docker test provisions Vaultwarden, creates a disposable account, and runs
the Rust live integration test. The test container logs provisioning and test
milestones without printing CLI output or account data. The test verifies KeePass
login/folder import, attachment and history preservation, reverse backups for
empty and populated destinations, byte-for-byte preservation of existing
destination databases, supported P-256 passkey import, and fail-closed rejection
of unsupported passkey formats. It verifies a pinned Bitwarden Chromium extension
by logging into the disposable account and confirming that the imported passkey
item is synchronized and visible. It also verifies a browser WebAuthn assertion
using the imported passkey in a virtual authenticator. The test does not claim
that the extension completed an actual passkey autofill/sign-in gesture. Passkey IDs are normalized from KeePassXC's
base64url byte representation into Bitwarden's credential ID format in both
transfer directions.

This builds the Rust CLI/test runner, starts a disposable Vaultwarden instance,
creates a random test-only account, and configures trusted local HTTPS automatically.
It checks KeePass-to-Vaultwarden import, passwords, URLs, attachment content and
original filenames, KeePass history archives, and Vaultwarden-to-KeePass backups for
empty and populated destinations, preserving the original files byte-for-byte.
It also checks native P-256/ECDSA passkey transfer both ways and fail-closed
rejection of unsupported passkey formats without changing the source or
destination. The passkey mapping and test limitations are documented in
[docs/passkey-transfer.md](docs/passkey-transfer.md).

The Rust HTTPS client uses the system certificate trust store, including the
test container's generated certificate; certificate validation is never disabled.
No ports or host directories are exposed/mounted, and the running containers
have no external network access. Vaultwarden data, CLI state,
and test files live in container `tmpfs`; account secrets and the TLS private key
are generated in memory, and only the public certificate is installed in the
container trust store. Workflow intermediates still use signed age encryption and
FIFO handoffs. The launcher removes containers and their test data on success,
failure, or interruption; it retains only the reusable Docker image/build cache.
As with other memory-only tests, use a host/VM with swap disabled or encrypted
if memory paging is a concern. Initial image builds require internet access.

The Rust integration test is ignored by default and requires an isolated, disposable
Vaultwarden instance, a test-only unlocked Bitwarden CLI session, and local HTTPS.
Set `VAULTWARDEN_TEST_URL`, `BW_SESSION`, and `BW_CLI` (defaults to `bw`), then run:

```bash
cargo test --test live_round_trip -- --ignored --nocapture
```

The test creates only synthetic KeePass entries and attachments, imports through
Rust `--bw-cli`, runs `--bw-attachments` to preserve the original filename and
binary contents, and verifies the JSON history archive before performing both
empty and populated-database reverse backups. It refuses non-local
HTTPS targets and never replaces an existing destination database. Passkey entries
also include supported P-256 import and fail-closed rejection of unsupported
formats; the test does not verify WebAuthn sign-in.

Rust runs report `run_started`, `run_completed`, or `run_failed` as JSON Lines on
stderr. These events contain only the workflow mode, timing, dry-run state, and
aggregate database count; they do not write run-log files or include credentials,
entry or attachment names, or entry contents.

a small proof-of-concept project for testing a strongbox/keepass export -> vaultwarden mirror while preserving item history and attachments as much as the target api allows. functionality to mirror from vaultwarden to keepass has also been added.

i was able to successfully import two keepass databases into vaultwarden, retaining attachments and history from keepass.

to retain history from keepass, the project cannot create historical entries directly in vaultwarden, so the history of each entry (if there is history) is attached as a "keepass-history.json" to their respective entries in vaultwarden.

the conversion from keepass to vaultwarden happens by extracting details from the keepass database into xml, then importing the xml into vaultwarden. two passes are made with this, one for entries as they are currently and one for their history.

Any temporary data generated by the project that is saved to disk is encrypted
using an ephemeral post-quantum age identity and signed with an ML-DSA-65 key.

---

## What this repo contains

- a Rust CLI for KeePass inspection, encrypted Bitwarden CLI imports, and
  Vaultwarden-to-KeePass backups
- offline tests and an opt-in disposable Vaultwarden integration test
- migration documentation in `docs/`

## Working assumptions

- multiple Keepass databases may be imported over time
- the `nerdhirn` database should be handled as its own dedicated organization in Vaultwarden
- live imports should be dry-run first until the mapping is validated

## Quick setup

```bash
cargo build --release
./target/release/mirrorvault --encrypt-config < sample.config.json
```

Also install `bw`. The Rust CLI performs post-quantum age encryption natively
and does not require `age`, `age-keygen`, `keepassxc-cli`, or `openssl`. The
web interface also uses native Rust encryption and identity generation.

Configuration is stored in `config.json.age`. Supply config JSON through
`--encrypt-config` on stdin, using an in-memory producer for real credentials;
never edit or save a plaintext credential-bearing JSON file. On first launch,
the app generates a dedicated age identity in macOS Keychain and an encrypted
empty config if no config exists. Keychain access must succeed; there is no
plaintext-key fallback. Shared
Vaultwarden settings live under `global`; each entry in `keepass_databases`
defines one KeePass database or Vaultwarden backup target. A database's
`keepass_paths` can contain one or more KDBX paths; `keepass_path` remains
available for a single path. Command-line values override the corresponding
configuration values. The Rust CLI accepts `vaultwarden_to_keepass` and
`keepass_to_vaultwarden` modes and aliases, providing dry-run reports,
`--bw-cli` imports, `--bw-attachments`, and reverse backups.
Rust emits operational events to stderr without writing a log file.
Temporary raw exports and
downloaded attachments are staged under `temp/` as age-encrypted files using a
pair of fresh post-quantum age identities kept only in memory for that run.
KeePass exports target Vaultwarden's recipient and Vaultwarden exports target
KeePass's recipient. Both folders
are ignored by git.
Config must be a regular age-encrypted file, restricted to owner-only
permissions (`0600`). Plaintext config is rejected.
On first run, the script also creates a repo-local ML-DSA-65 signing keypair
under `keys/`, age-encrypted under the config recipient, and ignores it in git.
Legacy plaintext signing keys are rejected. Each encrypted temp artifact is signed and
verified before use; age authenticates the plaintext during decryption.

See [ENCRYPTION.md](ENCRYPTION.md) for the age identity lifecycle, encrypted
staging, named-pipe handoffs, and data-at-rest boundaries. See
[SIGNING.md](SIGNING.md) for the ML-DSA-65 key lifecycle, generated signatures,
verification order, and intended security properties.

## Local web interface

An optional browser interface is available for running the existing workflows:

```bash
python scripts/web_frontend.py
```

Live browser workflows ask the Rust CLI to generate a per-run in-memory age
identity to encrypt run-scoped signing-key files, which are removed afterward.
No external age tools or Keychain access are needed for these transient runs.
Browser config remains stdin-only; persistent CLI config still uses Keychain.

Open the loopback URL printed by the command. The server binds only to
`127.0.0.1`; it does not expose a network service. Form values are submitted
to the Rust CLI over stdin and are not saved as browser settings or a config
file. The interface does not persist run logs. Existing encrypted temporary
staging and cleanup remain in effect. Live imports and backups require explicit
confirmation, and the same CLI safety checks still apply.
The Vaultwarden URL field checks HTTPS connectivity from the browser. If the
browser check fails or is blocked by the server's cross-origin policy, the
interface tries a trusted HTTPS connection from Mirrorvault and labels the
result accordingly. In Docker, its network and certificate trust may differ
from the browser's. A checkmark does not verify Vaultwarden functionality or
authentication, and plain HTTP remains disallowed.
Running the interface locally requires the Rust toolchain; Compose builds the
Rust CLI into its image.
The Technical details tab describes the architecture, workflows, security
boundaries, and container storage.

The KeePass-to-Vaultwarden dry run inspects the selected KeePass database
without connecting to Vaultwarden. Vaultwarden-to-KeePass operations use the
local Bitwarden CLI session (or the optional master password entered for that
run). Stop the interface with Ctrl-C when finished.

### Docker Compose

Docker Compose is available for running the Rust CLI-backed interface in a container.
Set the input directory to the host folder containing the source KDBX files;
it is mounted read-only at `/data`. The backup directory is mounted at
`/exports` and is the only persistent workflow output.

```bash
mkdir -p data exports
PUID="$(id -u)" PGID="$(id -g)" docker compose up --build
```

By default the service mounts `./data` and `./exports`. To use another source
folder, run `KEEPASS_DATA_DIR=/path/to/keepass-files docker compose up`. Enter
KDBX paths as container paths such as `/data/source.kdbx`; backups are written
to `/exports`. The web port is published only on host loopback.
If that subnet conflicts with another local network, set
`MIRRORVAULT_SUBNET` to an unused private IPv4 subnet before starting Compose.

For live Vaultwarden operations, configure and log into the Bitwarden CLI in
the running container:

```bash
docker compose exec --user "$(id -u):$(id -g)" web bw config server https://vault.example.com
docker compose exec --user "$(id -u):$(id -g)" web bw login --apikey
```

The CLI state, encrypted staging files, and temporary signing keys live in
container memory and are cleared when the container stops. Configure and log
into the CLI again after a restart. The interface accepts the Vaultwarden
master password for an individual run when needed to unlock the CLI; it is not
saved.

## Temp data security

Sensitive intermediate data is not intentionally stored on disk in plaintext.
Vaultwarden JSON exports, downloaded Vaultwarden attachments, and KeePass XML
imports are staged in `temp/` as `.age` files before use.

For every run, the app generates separate KeePass and Vaultwarden post-quantum
age identities natively in Rust.
The private identities are kept in memory only and discarded
when the run exits. Temporary sensitive payloads are encrypted and signed before
being written under `temp/`.

The Bitwarden CLI import requires a file path. The CLI decrypts the signed
artifact only after verification and streams plaintext through a
permission-restricted named pipe. Vaultwarden export and attachment output are
captured in memory and encrypted before staging.
The pipe stores no file content on disk.
The encrypted temp tree is removed at the end of the run.
Finished Vaultwarden-to-KeePass backups are moved to `exports/`;
KeePass-to-Vaultwarden work uses `temp/` only for intermediate data.

`config.json.age` and signing-key files use a separate persistent
age identity stored in macOS Keychain, never in a plaintext identity file.
On systems without Keychain, supply `MIRRORVAULT_CONFIG_IDENTITY` from an
in-memory secret provider; otherwise the app fails explicitly. Final
`.kdbx` files use KeePass database encryption rather than age.

Vaultwarden connections require HTTPS and a certificate trusted by the local
system. Plain HTTP and invalid or untrusted certificates are rejected before a
Vaultwarden operation begins. Before any Bitwarden CLI import, export, or
attachment download, the Rust CLI also compares the configured
`vaultwarden_url` with the CLI's `serverUrl`. A missing or different server
stops the run. If the CLI is logged in to another server, log out, configure
the intended server, and log in again before retrying.

Bitwarden organization, item, and attachment identifiers used in CLI arguments
must start with an ASCII letter or digit and contain only ASCII letters, digits,
hyphens, and underscores. The optional `bw_cli` configuration selects an
executable and must only be set in trusted configuration; it is not a sandbox
for untrusted programs. The default executable is `bw` on `PATH`.

Secret values are not accepted as CLI arguments. Configure KeePass passwords
and Vaultwarden API keys in the age-encrypted `config.json.age`, or use the
local web interface.

## Example dry-run for a single database

```bash
scripts/mirror_keepass_to_vaultwarden \
  --db /path/to/nerdhirn.kdbx \
  --org-name nerdhirn \
  --dry-run
```

## Example for multiple databases in a directory

```bash
scripts/mirror_keepass_to_vaultwarden \
  --db-dir /path/to/keepass-databases \
  --dry-run
```

This only reads the KeePass database and prints a summary; it does not contact
or write to Vaultwarden.
The mutation-only `--bw-cli` and `--bw-attachments` workflows cannot be combined
with `--dry-run`; those combinations stop before importing or uploading data.
Dry-run summaries include a passkey count. The Rust CLI imports databases whose
entries are all supported P-256/ECDSA passkeys using the native Bitwarden JSON
passkey format.
Vaultwarden-to-KeePass backups map native
`login.fido2Credentials` records into protected KeePassXC `KPEX_PASSKEY_*`
attributes. Unsupported algorithms or incomplete credentials stop before target
changes or destination writes. Mixed databases containing both passkey and
ordinary entries are explicitly rejected rather than partially migrated.

The command launcher and Docker integration test are documented in
[scripts/README.md](scripts/README.md).

## Live encrypted import

Do not use the prototype's old direct API path for live writes. Use the official
Bitwarden CLI import format instead:

```bash
bw config server https://vault.risk-mermaid.ts.net
bw login --apikey
bw unlock --raw

scripts/mirror_keepass_to_vaultwarden \
  --config-file config.json.age \
  --db ./nerdhirn.kdbx \
  --bw-cli
```

After the item import succeeds, run the separate preservation pass with the
same source and organization settings:

```bash
scripts/mirror_keepass_to_vaultwarden \
  --config-file config.json.age \
  --db ./nerdhirn.kdbx \
  --bw-attachments
```

The Rust CLI serializes supported KeePass data to XML in memory and passes it
to `bw import keepass2xml --organizationid ...` for ordinary entries. Supported
passkey-only databases use the native Bitwarden JSON `bitwardenjson` import
route; mixed databases and unsupported passkeys are rejected before writes.
Vaultwarden receives the
Bitwarden-encrypted records; no plaintext cipher POST is used. Before the
handoff, the workflow confirms that `bw status` reports the same server as
`vaultwarden_url`. The CLI session key is intentionally not stored in the
repository. For a noninteractive shell, export it explicitly:

```bash
export BITWARDENCLI_APPDATA_DIR=/tmp/nerdhirn-bw-cli
export BW_SESSION="$(bw unlock --raw)"
```

## Reverse backup from Vaultwarden to KeePass

Use the same `config.json.age` file, then run the reverse backup mode. If
`vaultwarden_master_password` is not set in JSON, unlock the Bitwarden CLI first
with `export BW_SESSION="$(bw unlock --raw)"`.

```bash
bw config server https://vault.risk-mermaid.ts.net

scripts/mirror_keepass_to_vaultwarden \
  --config-file config.json.age \
  --vaultwarden-to-keepass
```

By default this creates a temporary timestamped Vaultwarden JSON export and
downloads attachments under `temp/`; those temp files are age-encrypted on disk.
It then decrypts them in memory while writing an encrypted KeePass backup named
after the Vaultwarden source, moves the finished KDBX to `exports/`, then
deletes the temp files before exiting. Organization exports use the organization name,
for example `exports/nerdhirn-20260923-143012.kdbx`. Personal vault exports use
a safe slug of `vaultwarden_username` or `vaultwarden_email`, so an email address
like `will@example.com` becomes a filesystem-safe name. Set
`keepass_backup_path` on a database entry or pass `--backup-db` to choose the
base KDBX path. The backup database is encrypted with `keepass_password`.

For an organization export, set `vaultwarden_organization_name`, and optionally
set `vaultwarden_organization_id` to avoid lookup. For a personal vault export,
leave the organization fields empty and set `vaultwarden_username` or
`global.vaultwarden_email`.
For a quick count without creating the KDBX, add `--dry-run`.

## Notes

- A live import needs an unlocked Bitwarden CLI session and, if desired, a target organization.
- KeePass revision history is retained as a per-item JSON attachment; keep the original encrypted KDBX as the authoritative source archive.
