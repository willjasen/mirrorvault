#!/usr/bin/env python3
"""Exercise KeePassXC passkey detection and fail-closed import behavior."""

from __future__ import annotations

import contextlib
import base64
import io
import secrets
import sys
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

from pykeepass import PyKeePass, create_database
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mirror_keepass_to_vaultwarden as mirror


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
        private_key = ec.generate_private_key(ec.SECP256R1())
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        entry.set_custom_property(
            "KPEX_PASSKEY_CREDENTIAL_ID",
            base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("="),
            protect=True,
        )
        entry.set_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem, protect=True)
        if not partial:
            entry.set_custom_property("KPEX_PASSKEY_RELYING_PARTY", "example.invalid")
            entry.set_custom_property("KPEX_PASSKEY_USERNAME", "synthetic-user")
            entry.set_custom_property(
                "KPEX_PASSKEY_USER_HANDLE",
                base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("="),
                protect=True,
            )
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
            if not partial:
                converted = mirror.keepass_entry_to_bitwarden_passkey(db.entries[0])
                assert converted["keyType"] == "public-key"
                assert converted["keyAlgorithm"] == "ECDSA"
                assert converted["keyCurve"] == "P-256"
                assert converted["discoverable"] == "true"
                der = base64.urlsafe_b64decode(converted["keyValue"] + "==")
                restored_key = serialization.load_der_private_key(der, password=None)
                assert isinstance(restored_key, ec.EllipticCurvePrivateKey)
                restored_props = mirror.bitwarden_passkey_to_keepass_properties(converted)
                expected_kpex_id = base64.urlsafe_b64encode(
                    uuid.UUID(converted["credentialId"]).bytes
                ).decode("ascii").rstrip("=")
                assert restored_props["KPEX_PASSKEY_CREDENTIAL_ID"] == expected_kpex_id
                assert restored_props["KPEX_PASSKEY_RELYING_PARTY"] == converted["rpId"]
                restored_pem_key = serialization.load_pem_private_key(
                    restored_props["KPEX_PASSKEY_PRIVATE_KEY_PEM"].encode("ascii"), password=None
                )
                assert restored_pem_key.private_numbers() == restored_key.private_numbers()
                invalid_discoverable = {**converted, "userHandle": None, "discoverable": "true"}
                try:
                    mirror.bitwarden_passkey_to_keepass_properties(invalid_discoverable)
                except ValueError:
                    pass
                else:
                    raise AssertionError("discoverable credential without a user handle was accepted")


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
        password = create_fixture(path, passkey=True, partial=True)
        try:
            mirror.require_no_unsupported_passkeys(path, password)
        except SystemExit as exc:
            message = str(exc)
        else:
            raise AssertionError("passkey database was not rejected")
        assert "No Vaultwarden changes were made" in message
        assert "Synthetic passkey" not in message
        assert "passkey-user" not in message
        assert "SYNTHETIC_CREDENTIAL_ID" not in message


def test_bitwarden_import_rejects_before_cli_or_network() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-before-cli-") as temp_dir:
        path = Path(temp_dir) / "synthetic.kdbx"
        password = create_fixture(path, passkey=True, partial=True)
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
        password = create_fixture(path, passkey=True, partial=True)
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
        with patch.object(sys, "argv", argv), patch.object(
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
        password = create_fixture(path, passkey=True, partial=True)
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
        with patch.object(sys, "argv", argv), patch.object(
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
        password = create_fixture(path, passkey=True, partial=True)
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
        with patch.object(sys, "argv", argv), patch.object(
            mirror.requests, "get", side_effect=AssertionError("network request made")
        ), contextlib.redirect_stdout(output):
            mirror.main()
        assert '"with_passkeys": 1' in output.getvalue()
        assert "SYNTHETIC_PRIVATE_KEY_VALUE_MUST_NOT_APPEAR" not in output.getvalue()
        assert not list(root.glob("temp/**"))


def test_unsupported_prf_passkey_fails_closed() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-prf-unsupported-") as temp_dir:
        path = Path(temp_dir) / "prf.kdbx"
        password = create_fixture(path, passkey=True)
        db = PyKeePass(str(path), password=password)
        db.entries[0].set_custom_property("KPEX_PASSKEY_PRF", "synthetic-prf", protect=True)
        db.save()
        try:
            mirror.require_no_unsupported_passkeys(path, password)
        except SystemExit as exc:
            assert "No Vaultwarden changes were made" in str(exc)
            assert "synthetic-prf" not in str(exc)
        else:
            raise AssertionError("PRF passkey should fail closed")


def test_backup_ineligible_passkey_fails_closed() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-backup-ineligible-") as temp_dir:
        path = Path(temp_dir) / "backup-ineligible.kdbx"
        password = create_fixture(path, passkey=True)
        db = PyKeePass(str(path), password=password)
        db.entries[0].set_custom_property("KPEX_PASSKEY_FLAG_BE", "0")
        db.save()
        try:
            mirror.require_no_unsupported_passkeys(path, password)
        except SystemExit as exc:
            assert "backup-eligible credentials" in str(exc)
            assert "No Vaultwarden changes were made" in str(exc)
        else:
            raise AssertionError("backup-ineligible passkey should fail closed")


def test_kpxc_32_byte_credential_id_fails_closed() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-32-byte-id-") as temp_dir:
        path = Path(temp_dir) / "keepassxc-standard-id.kdbx"
        password = create_fixture(path, passkey=True)
        db = PyKeePass(str(path), password=password)
        db.entries[0].set_custom_property(
            "KPEX_PASSKEY_CREDENTIAL_ID",
            base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("="),
            protect=True,
        )
        db.save()
        try:
            mirror.require_no_unsupported_passkeys(path, password)
        except SystemExit as exc:
            assert "No Vaultwarden changes were made" in str(exc)
        else:
            raise AssertionError("32-byte KeePassXC credential ID should not be imported as a usable passkey")


def test_32_byte_id_rejects_before_cli_or_network() -> None:
    with tempfile.TemporaryDirectory(prefix="passkey-32-byte-before-cli-") as temp_dir:
        path = Path(temp_dir) / "keepassxc-standard-id.kdbx"
        password = create_fixture(path, passkey=True)
        db = PyKeePass(str(path), password=password)
        db.entries[0].set_custom_property(
            "KPEX_PASSKEY_CREDENTIAL_ID",
            base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("="),
            protect=True,
        )
        db.save()
        with patch.object(
            mirror, "configure_bitwarden_server", side_effect=AssertionError("server configured")
        ):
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
                assert "16-byte UUID credential IDs" in str(exc)
                assert "No Vaultwarden changes were made" in str(exc)
            else:
                raise AssertionError("32-byte KPEX ID was not rejected before setup")


def main() -> None:
    test_detects_complete_and_partial_kpex_entries()
    test_ordinary_entry_is_not_flagged()
    test_rejection_does_not_leak_passkey_values()
    test_bitwarden_import_rejects_before_cli_or_network()
    test_main_bw_cli_path_rejects_before_server_or_cli_setup()
    test_main_rejects_before_age_or_http_for_live_legacy_path()
    test_dry_run_reports_passkey_count_without_writing_vault()
    test_unsupported_prf_passkey_fails_closed()
    test_backup_ineligible_passkey_fails_closed()
    test_kpxc_32_byte_credential_id_fails_closed()
    test_32_byte_id_rejects_before_cli_or_network()
    print("passkey detection tests passed")


if __name__ == "__main__":
    main()
