# Strongbox/KeePass to Vaultwarden migration runbook

> Historical migration record. The original Python implementation has been
> removed. Use the Rust CLI instructions in the repository README for current
> operations. The current attachment/history workflow is documented below.

This document records the migration of the `nerdhirn.kdbx` KeePass database into
the Vaultwarden organization named `nerdhirn`.

## Result

The completed migration contains:

- 73 imported vault items
- 8 original KeePass binary attachments
- 56 preserved KeePass history archives
- 64 total Vaultwarden attachments
- 15 OTP entries carried into the imported items

The target organization ID was:

```text
ec9e6800-30a1-416e-8611-b2c5389a52dc
```

## Repository tooling at migration time

- Python prototype — exporter, dry-run validator, encrypted import wrapper, and attachment/history synchronizer
- `docs/strongbox-migration-plan.md` — original migration design
- `sample.config.json` — configuration template
- `.gitignore` — excludes credentials, exports, virtual environments, and KDBX files

## Configuration

Create `config.json.age` using `mirrorvault --encrypt-config`, supplying the
following JSON structure on stdin from an in-memory producer. Never save a
plaintext configuration containing credentials. The app generates its config
identity in macOS Keychain on first launch; do not commit encrypted config.

```json
{
  "global": {
    "mode": "",
    "vaultwarden_url": "",
    "vaultwarden_master_password": "",
    "output_dir": "",
    "temp_dir": "",
    "log_dir": "",
    "key_dir": ""
  },
  "keepass_databases": [
    {
      "keepass_path": "",
      "keepass_password": "",
      "keepass_key_file": "",
      "vaultwarden_organization_name": ""
    }
  ]
}
```

`output_dir` is only used for final Vaultwarden-to-KeePass `.kdbx` backups.
KeePass-to-Vaultwarden staging uses `temp_dir`.

The Vaultwarden OAuth token is useful for API checks, but the actual encrypted
import uses the Bitwarden CLI account session. Keep the Vaultwarden account
master password out of shell history.
Every configured database in a single command uses `global.mode` as the selected direction.

## Initial validation

Current dry-run and import instructions are maintained in the repository
[README](../README.md). The Rust CLI reports item, history, OTP, attachment,
and passkey counts without writing to Vaultwarden.

## Encrypted item import

The direct Vaultwarden cipher API was intentionally not used. Vaultwarden
expects Bitwarden-encrypted cipher payloads, so posting plaintext KeePass
fields would be unsafe and incompatible.

Use the official Bitwarden CLI instead. A compatible CLI was installed at:

```text
/Users/willjasen/.nvm/versions/node/v20.19.1/bin/bw
```

Configure and authenticate it:

```bash
export PATH="/Users/willjasen/.nvm/versions/node/v20.19.1/bin:$PATH"
bw config server "https://vault.risk-mermaid.ts.net"
bw login --apikey
```

For a clean, isolated CLI state:

```bash
export BITWARDENCLI_APPDATA_DIR=/tmp/nerdhirn-bw-cli
export BW_SESSION="$(bw unlock --raw)"
bw sync
```

Confirm the organization is visible:

```bash
bw list organizations --raw
```

The Rust CLI now runs this supported import:

```bash
scripts/mirror_keepass_to_vaultwarden \
  --config-file config.json.age \
  --db ./nerdhirn.kdbx \
  --bw-cli
```

After the item import succeeds, run the separate attachment/history pass with
the same database and organization settings:

```bash
scripts/mirror_keepass_to_vaultwarden \
  --config-file config.json.age \
  --db ./nerdhirn.kdbx \
  --bw-attachments
```

The CLI performs this transformation:

```text
KDBX -> KeePass XML -> bw import keepass2xml -> Vaultwarden organization
```

Temporary XML and JSON staging data is written under `temp_dir` as signed
age-encrypted artifacts. Verified plaintext is streamed to external CLIs through
permission-restricted named pipes, whose contents are never stored on disk.

## Attachments and history preservation

The standard KeePass XML importer imported current item fields but did not
preserve KeePass revisions or binary attachments. The historical Python
prototype included a second pass for both. The Rust workflow now performs that
separate pass with `--bw-attachments` after `--bw-cli`. Original attachment
filenames are sent as in-memory metadata through the Bitwarden CLI local API;
payloads are staged only as signed age ciphertext in opaque, private paths.
History is serialized as a per-item `keepass-history-N.json` attachment,
including complete serialized KeePass revision entries.

The attachment pass rejects missing or ambiguous item matches before uploads
and verifies the returned filename metadata. It requires an unlocked Bitwarden
CLI session and a compatible CLI with local `bw serve` Unix-socket support.
Vaultwarden does not render KeePass revisions in its native History panel.
Retain the original encrypted `.kdbx` as the authoritative source archive.

Vaultwarden does not render KeePass revisions in its native History panel.
Retain the original `.kdbx` as the authoritative source archive.

## Verification

Use the Bitwarden CLI to inspect the organization:

```bash
bw sync
bw list items \
  --organizationid "ec9e6800-30a1-416e-8611-b2c5389a52dc" \
  --raw
```

The final verification found:

- 73 organization items
- 64 attachments
- 56 `keepass-history-*.json` archives
- 8 original source binaries

## Security and operational notes

- Keep `config.json.age`, `.kdbx`, encrypted exports, and CLI session keys private.
- Never create raw Vaultwarden JSON exports on disk; stage exports only as signed age ciphertext and remove each run's staging directory in a `finally` path.
- Keep the original KDBX backup until the Vaultwarden data has been reviewed.
- The history JSON files contain historical passwords and must be treated as
  highly sensitive.
- Rust refuses the old plaintext direct-API import path.
- For additional KeePass databases, perform one organization import per
  database and use a distinct `vaultwarden_organization_id`.

  ## Personal-vault import

  To import a database into the account's personal vault, leave
  `vaultwarden_organization_id` unset. The same encrypted importer is used, but
  the CLI command omits `--organizationid`:

  ```bash
  scripts/mirror_keepass_to_vaultwarden \
    --config-file config.json.age \
    --db ./willjasen.kdbx \
    --bw-cli
  ```

  The personal import uses the same separate `--bw-attachments` pass for binary
  attachments and KeePass history.
