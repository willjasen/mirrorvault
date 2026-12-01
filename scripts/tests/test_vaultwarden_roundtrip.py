#!/usr/bin/env python3
"""Run real KeePass/Bitwarden CLI round trips against an isolated test server."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from pykeepass import PyKeePass, create_database

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mirror_keepass_to_vaultwarden as mirror


def require_disposable_target(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {
        "localhost",
        "127.0.0.1",
        "host.docker.internal",
    } or not parsed.port:
        raise SystemExit(
            "Round-trip test refuses non-local targets; use HTTPS on localhost or "
            "host.docker.internal with an explicit port."
        )


def cli_json(cli: str, *arguments: str) -> object:
    result = subprocess.run(
        [cli, *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=os.environ.copy(),
    )
    return json.loads(result.stdout)


def make_database(path: Path, *, populated: bool) -> tuple[str, bytes]:
    password = secrets.token_urlsafe(32)
    database = create_database(str(path), password=password)
    if populated:
        database.add_entry(
            database.root_group,
            "KeePass-only sentinel",
            "local-user",
            "local-secret",
            "https://local.example.invalid",
            "preserve this entry",
            force_creation=True,
        )
    database.save()
    return password, path.read_bytes()


def main() -> None:
    url = os.environ.get("VAULTWARDEN_TEST_URL", "")
    cli = os.environ.get("BW_CLI", "bw")
    require_disposable_target(url)
    if not os.environ.get("BW_SESSION"):
        raise SystemExit("Unlock the isolated test Bitwarden CLI before running this test.")
    master_password = os.environ.get("VAULTWARDEN_TEST_MASTER_PASSWORD", "")
    if not master_password:
        raise SystemExit("VAULTWARDEN_TEST_MASTER_PASSWORD is required in the test process environment.")

    with tempfile.TemporaryDirectory(prefix="mirrorvault-roundtrip-") as temp_dir:
        root = Path(temp_dir)
        source = root / "source.kdbx"
        source_password = secrets.token_urlsafe(32)
        source_db = create_database(str(source), password=source_password)
        source_db.add_entry(
            source_db.root_group,
            "Synthetic KeePass login",
            "kp-user",
            "keepass-generated-secret",
            "https://example.invalid",
            "roundtrip fixture",
            force_creation=True,
        )
        source_db.save()
        source_titles = [entry.title for entry in source_db.entries]
        print(f"KeePass -> Vaultwarden: source entry names {json.dumps(source_titles)}")

        mirror.import_with_bitwarden_cli(
            source,
            source_password,
            url,
            "",
            root / "temp",
            root / "keys",
            cli=cli,
        )
        imported_items = cli_json(cli, "list", "items", "--raw")
        verified_items = [
            item
            for item in imported_items
            if item.get("name") == "Synthetic KeePass login"
            and (item.get("login") or {}).get("username") == "kp-user"
            and (item.get("login") or {}).get("password") == "keepass-generated-secret"
        ]
        if not verified_items:
            raise AssertionError("KeePass item was not imported intact into Vaultwarden")
        verified_titles = [item.get("name", "(untitled)") for item in verified_items]
        print(f"KeePass -> Vaultwarden: verified Vaultwarden entry names {json.dumps(verified_titles)}")

        for populated in (False, True):
            destination = root / ("destination-populated.kdbx" if populated else "destination-empty.kdbx")
            destination_password, original_bytes = make_database(destination, populated=populated)
            original = PyKeePass(str(destination), password=destination_password)
            existing_titles = [entry.title for entry in original.entries]
            print(
                f"Vaultwarden -> KeePass ({'populated' if populated else 'empty'} destination): "
                f"existing entry names before backup {json.dumps(existing_titles)}"
            )
            backup_password = secrets.token_urlsafe(32)
            result = mirror.run_vaultwarden_to_keepass_backup(
                label="roundtrip-test",
                output_dir=root / "backups",
                temp_dir=root / "temp",
                key_dir=root / "keys",
                backup_db=destination,
                keepass_password=backup_password,
                keepass_key_file=None,
                vaultwarden_url=url,
                organization_name=None,
                organization_id=None,
                bw_cli=cli,
                vaultwarden_master_password=master_password,
                dry_run=False,
                overwrite=False,
            )
            backup_path = Path(result["backup"]["database"])
            if backup_path == destination or not backup_path.exists():
                raise AssertionError("reverse sync did not create a distinct timestamped backup")
            if destination.read_bytes() != original_bytes:
                raise AssertionError("reverse sync modified the existing KeePass database")
            expected_titles = ["KeePass-only sentinel"] if populated else []
            preserved_titles = [entry.title for entry in original.entries]
            if preserved_titles != expected_titles:
                raise AssertionError("reverse sync changed the existing KeePass entries")
            restored = PyKeePass(str(backup_path), password=backup_password)
            backup_titles = [entry.title for entry in restored.entries]
            if "Synthetic KeePass login" not in backup_titles:
                raise AssertionError("Vaultwarden item is missing from the KeePass backup")
            print(
                f"Vaultwarden -> KeePass ({'populated' if populated else 'empty'} destination): "
                f"backup entry names {json.dumps(backup_titles)}; "
                f"preserved destination names {json.dumps(preserved_titles)}; "
                "original bytes unchanged"
            )


if __name__ == "__main__":
    main()
