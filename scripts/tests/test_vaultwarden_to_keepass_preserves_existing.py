#!/usr/bin/env python3
"""Verify Vaultwarden backup creation preserves empty and populated KeePass DBs."""

from __future__ import annotations

import secrets
import sys
import tempfile
from pathlib import Path

from pykeepass import PyKeePass, create_database

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mirror_keepass_to_vaultwarden as mirror


VAULT_EXPORT = {
    "folders": [],
    "collections": [],
    "items": [
        {
            "id": "synthetic-item-id",
            "type": 1,
            "name": "Synthetic Vaultwarden login",
            "login": {
                "username": "synthetic-user",
                "password": "synthetic-vault-password",
                "uris": [{"uri": "https://example.invalid"}],
            },
        }
    ],
}


def make_keepass(path: Path, *, populated: bool) -> tuple[str, bytes]:
    password = secrets.token_urlsafe(32)
    database = create_database(str(path), password=password)
    if populated:
        database.add_entry(
            database.root_group,
            "Keepass-only sentinel",
            "local-user",
            "local-secret",
            "https://local.example.invalid",
            "must remain unchanged",
            force_creation=True,
        )
    database.save()
    return password, path.read_bytes()


def run_case(*, populated: bool) -> None:
    with tempfile.TemporaryDirectory(prefix="vaultwarden-to-keepass-preserve-") as temp_dir:
        root = Path(temp_dir)
        original_path = root / "keepass.kdbx"
        original_password, original_bytes = make_keepass(original_path, populated=populated)
        backup_password = secrets.token_urlsafe(32)

        if original_path.read_bytes() != original_bytes:
            raise AssertionError("existing KeePass database was modified")

        original = PyKeePass(str(original_path), password=original_password)
        expected_titles = ["Keepass-only sentinel"] if populated else []
        if [entry.title for entry in original.entries] != expected_titles:
            raise AssertionError("existing KeePass entries were changed")

        # The direct writer must reject the source path, then the production
        # orchestration's timestamped destination must receive the new backup.
        try:
            mirror.backup_vaultwarden_to_keepass(
                VAULT_EXPORT,
                original_path,
                backup_password,
                overwrite=False,
            )
        except SystemExit as exc:
            if "already exists" not in str(exc):
                raise
        else:
            raise AssertionError("backup writer accepted an existing database path")
        if original_path.read_bytes() != original_bytes:
            raise AssertionError("attempting a backup overwrote the existing database")

        backup_path = root / "vaultwarden-backup.kdbx"
        backup_result = mirror.backup_vaultwarden_to_keepass(
            VAULT_EXPORT,
            backup_path,
            backup_password,
            overwrite=False,
        )
        backup = PyKeePass(str(backup_path), password=backup_password)
        if [entry.title for entry in backup.entries] != ["Synthetic Vaultwarden login"]:
            raise AssertionError("Vaultwarden item was not written to a separate KeePass backup")
        if backup_result["items"] != 1:
            raise AssertionError("backup summary reported an unexpected item count")

        # The production reverse-sync orchestration writes its output next to
        # the requested path with a timestamp. Verify both source variants are
        # preserved when using the same naming rule as that workflow.
        timestamped = mirror.timestamp_path(original_path, "20990101-010101")
        if timestamped == original_path or timestamped.exists():
            raise AssertionError("timestamped backup path did not remain separate")
        mirror.backup_vaultwarden_to_keepass(
            VAULT_EXPORT,
            timestamped,
            secrets.token_urlsafe(32),
            overwrite=False,
        )
        if original_path.read_bytes() != original_bytes:
            raise AssertionError("timestamped reverse backup modified the source database")


def main() -> None:
    run_case(populated=False)
    run_case(populated=True)
    print("Vaultwarden to KeePass preservation tests passed")


if __name__ == "__main__":
    main()
