#!/usr/bin/env python3
"""Exercise KeePassXC passkey detection and fail-closed import behavior."""

from __future__ import annotations

import contextlib
import io
import secrets
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from pykeepass import PyKeePass, create_database

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mirror_keepass_to_vaultwarden as mirror


SYNTHETIC_PRIVATE_VALUE = "SYNTHETIC_PRIVATE_KEY_VALUE_MUST_NOT_APPEAR"


def create_fixture(path: Path, *, passkey: bool, partial: bool = False) -> str:
    # Each encrypted test database gets a distinct, high-entropy password;
    # it remains in memory and is never printed or written separately.
    password = secrets.token_urlsafe(32)
    database = create_database(str(path), password=password)
    entry = database.add_entry(
        database.root_group,
        "Synthetic passkey" if passkey else "Ordinary login",
        "synthetic-user",
        "synthetic-password",
        "https://example.invalid",
        "synthetic notes",
        force_creation=True,
    )
    if passkey:
        entry.set_custom_property("KPEX_PASSKEY_CREDENTIAL_ID", "SYNTHETIC_CREDENTIAL_ID", protect=True)
        entry.set_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM", SYNTHETIC_PRIVATE_VALUE, protect=True)
        if not partial:
            entry.set_custom_property("KPEX_PASSKEY_RELYING_PARTY", "example.invalid")
            entry.set_custom_property("KPEX_PASSKEY_USERNAME", "synthetic-user")
            entry.set_custom_property("KPEX_PASSKEY_USER_HANDLE", "SYNTHETIC_USER_HANDLE", protect=True)
            entry.set_custom_property("KPEX_PASSKEY_FLAG_BE", "1")
            entry.set_custom_property("KPEX_PASSKEY_FLAG_BS", "1")
    database.save()
    return password


def test_detects_complete_and_partial_kpex_entries() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-detection-") as temp_dir:
        root = Path(temp_dir)
        for name, partial in (("complete.kdbx", False), ("partial.kdbx", True)):
            path = root / name
            password = create_fixture(path, passkey=True, partial=partial)
            db = PyKeePass(str(path), password=password)
            assert mirror.has_keepass_passkey(db.entries[0])
            assert mirror.count_keepass_passkeys(db.entries) == 1
            exported = mirror.item_to_dict(db.entries[0], db_name="synthetic")
            assert exported["has_passkey"] is True
            summary = mirror.summarize_items([exported])
            assert summary["with_passkeys"] == 1


def test_ordinary_entry_is_not_flagged() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-ordinary-") as temp_dir:
        path = Path(temp_dir) / "ordinary.kdbx"
        password = create_fixture(path, passkey=False)
        db = PyKeePass(str(path), password=password)
        assert not mirror.has_keepass_passkey(db.entries[0])
        assert mirror.count_keepass_passkeys(db.entries) == 0
        assert mirror.summarize_items([mirror.item_to_dict(db.entries[0], "ordinary")])["with_passkeys"] == 0
        mirror.require_no_unsupported_passkeys(path, password)


def test_rejection_does_not_leak_passkey_values() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-safe-error-") as temp_dir:
        path = Path(temp_dir) / "synthetic.kdbx"
        password = create_fixture(path, passkey=True)
        try:
            mirror.require_no_unsupported_passkeys(path, password)
        except SystemExit as exc:
            message = str(exc)
        else:
            raise AssertionError("passkey database was not rejected")
        assert "1 KeePassXC passkey entry" in message
        assert "No Vaultwarden changes were made" in message
        assert "Keep the source database unchanged" in message
        assert "verify sign-in with it before removing the old credential" in message
        assert "Do not copy KeePassXC private-key fields" in message
        assert "Synthetic passkey" not in message
        assert SYNTHETIC_PRIVATE_VALUE not in message
        assert "SYNTHETIC_CREDENTIAL_ID" not in message


def test_bitwarden_import_rejects_before_cli_or_network() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-before-cli-") as temp_dir:
        path = Path(temp_dir) / "synthetic.kdbx"
        password = create_fixture(path, passkey=True)
        with patch.object(mirror, "configure_bitwarden_server", side_effect=AssertionError("server configured")):
            try:
                mirror.import_with_bitwarden_cli(
                    path,
                    password,
                    "https://vault.example.invalid",
                    "",
                    Path(temp_dir) / "temp",
                    Path(temp_dir) / "keys",
                    cli="nonexistent-bw-cli",
                )
            except SystemExit as exc:
                assert "No Vaultwarden changes were made" in str(exc)
            else:
                raise AssertionError("passkey import was not rejected")


def test_main_bw_cli_path_rejects_before_server_or_cli_setup() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-main-cli-") as temp_dir:
        root = Path(temp_dir)
        path = root / "synthetic.kdbx"
        password = create_fixture(path, passkey=True)
        argv = [
            "mirror",
            "--db",
            str(path),
            "--password",
            password,
            "--bw-cli",
            "--vault-url",
            "https://vault.example.invalid",
            "--config-file",
            str(root / "missing-config.json"),
        ]
        with patch.object(mirror, "load_config_file", return_value={}), patch.object(mirror, "RunLogger"), \
                patch.object(sys, "argv", argv), patch.object(
            mirror, "configure_bitwarden_server", side_effect=AssertionError("server configured")
        ):
            try:
                mirror.main()
            except SystemExit as exc:
                assert "No Vaultwarden changes were made" in str(exc)
            else:
                raise AssertionError("CLI route did not reject passkey entry")


def test_main_rejects_before_age_or_http_for_live_legacy_path() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-main-guard-") as temp_dir:
        root = Path(temp_dir)
        path = root / "synthetic.kdbx"
        password = create_fixture(path, passkey=True)
        argv = [
            "mirror",
            "--db",
            str(path),
            "--password",
            password,
            "--vault-url",
            "https://vault.example.invalid",
            "--api-key",
            "synthetic-token",
            "--config-file",
            str(root / "missing-config.json"),
        ]
        with patch.object(mirror, "load_config_file", return_value={}), patch.object(mirror, "RunLogger"), \
                patch.object(sys, "argv", argv), patch.object(
            mirror, "generate_age_identity", side_effect=AssertionError("staging started")
        ), patch.object(mirror.requests, "get", side_effect=AssertionError("network request made")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                try:
                    mirror.main()
                except SystemExit as exc:
                    assert "No Vaultwarden changes were made" in str(exc)
                else:
                    raise AssertionError("live path did not reject passkey entry")


def test_dry_run_reports_passkey_count_without_writing_vault() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-dry-run-") as temp_dir:
        root = Path(temp_dir)
        path = root / "synthetic.kdbx"
        password = create_fixture(path, passkey=True)
        argv = [
            "mirror",
            "--db",
            str(path),
            "--password",
            password,
            "--dry-run",
            "--vault-url",
            "https://vault.example.invalid",
            "--api-key",
            "synthetic-token",
            "--config-file",
            str(root / "missing-config.json"),
        ]
        output = io.StringIO()
        config = {"global": {"log_dir": str(root / "logs"), "key_dir": str(root / "keys"), "temp_dir": str(root / "temp")}}
        identity = mirror.generate_age_identity()["identity"]
        with patch.object(mirror, "load_config_file", return_value=config), \
                patch.object(mirror, "config_age_identity", return_value=identity), \
                patch.object(sys, "argv", argv), patch.object(
            mirror.requests, "get", side_effect=AssertionError("network request made")
        ), contextlib.redirect_stdout(output):
            mirror.main()
        assert '"with_passkeys": 1' in output.getvalue()
        assert "SYNTHETIC_PRIVATE_KEY_VALUE_MUST_NOT_APPEAR" not in output.getvalue()
        assert not list(root.glob("temp/**"))


def main() -> None:
    test_detects_complete_and_partial_kpex_entries()
    test_ordinary_entry_is_not_flagged()
    test_rejection_does_not_leak_passkey_values()
    test_bitwarden_import_rejects_before_cli_or_network()
    test_main_bw_cli_path_rejects_before_server_or_cli_setup()
    test_main_rejects_before_age_or_http_for_live_legacy_path()
    test_dry_run_reports_passkey_count_without_writing_vault()
    print("passkey detection tests passed")


if __name__ == "__main__":
    main()
