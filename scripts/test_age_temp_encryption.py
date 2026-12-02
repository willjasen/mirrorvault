#!/usr/bin/env python3
"""Verify temp files are age-encrypted and decryptable during a run."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import os
import ctypes
from unittest.mock import Mock, patch
from pathlib import Path
from cryptography.exceptions import InvalidSignature

import mirror_keepass_to_vaultwarden as mirror


def main() -> None:
    secret = b'{"password":"plaintext should not be visible"}\n'
    with tempfile.TemporaryDirectory(prefix="age-temp-encryption-") as temp_dir:
        run_temp_dir = Path(temp_dir)
        config_material = mirror.generate_age_identity()
        with patch.dict(os.environ, {"MIRRORVAULT_CONFIG_IDENTITY": config_material["identity"]}):
            signing_keys = mirror.ensure_signing_keypair(run_temp_dir / "keys")
            test_config_and_logs(run_temp_dir, config_material)
        transfers = mirror.generate_transfer_identities()
        if transfers["keepass"]["recipient"] == transfers["vaultwarden"]["recipient"]:
            raise AssertionError("source and destination share an age identity")
        age_material = transfers["keepass"]
        encrypted_path = run_temp_dir / "secret.json.age"
        mirror.write_secure_command_output(
            command=["python3", "-c", "import sys; sys.stdout.buffer.write(%r)" % secret],
            encrypted_path=encrypted_path,
            age_recipient=str(age_material["recipient"]),
            age_identity=age_material["identity"],
            signing_keys=signing_keys,
        )
        if list(run_temp_dir.glob("*identity*")):
            raise AssertionError("age identity was written to disk")
        encrypted_bytes = encrypted_path.read_bytes()
        if secret in encrypted_bytes or b"plaintext should not be visible" in encrypted_bytes:
            raise AssertionError("encrypted temp file contains plaintext secret")
        decrypted = mirror.read_secure_temp_artifact(
            encrypted_path=encrypted_path,
            age_identity=age_material["identity"],
            signing_keys=signing_keys,
        )
        if decrypted != secret:
            raise AssertionError("decrypted content did not match original secret")
        manifest_path = run_temp_dir / "attachment-manifest.json.age"
        mirror.write_secure_temp_artifact(
            plaintext=b'[{"file_name":"Sensitive Screenshot Name.png"}]',
            encrypted_path=manifest_path,
            age_recipient=str(age_material["recipient"]),
            signing_keys=signing_keys,
        )
        if b"Sensitive Screenshot" in manifest_path.read_bytes():
            raise AssertionError("encrypted manifest contains plaintext attachment name")
        if not encrypted_path.with_suffix(encrypted_path.suffix + ".sig").exists():
            raise AssertionError("encrypted artifact signature was not written")
        if encrypted_path.with_suffix(encrypted_path.suffix + ".plaintext.sig").exists():
            raise AssertionError("plaintext signature leaks a password-guessing oracle")
        original_encrypt = mirror.encrypt_bytes
        def replace_before_signing(data: bytes, path: Path, recipient: str) -> bytes:
            original_ciphertext = original_encrypt(data, path, recipient)
            original_encrypt(b"attacker replacement", path, recipient)
            return original_ciphertext
        with patch.object(mirror, "encrypt_bytes", side_effect=replace_before_signing):
            try:
                mirror.write_secure_temp_artifact(
                    plaintext=secret, encrypted_path=run_temp_dir / "pre-sign-swap.age",
                    age_recipient=age_material["recipient"], signing_keys=signing_keys,
                )
            except InvalidSignature:
                pass
            else:
                raise AssertionError("exporter signed substituted disk content")
        for source, target in (("keepass", "vaultwarden"), ("vaultwarden", "keepass")):
            artifact = run_temp_dir / f"{source}.age"
            mirror.write_secure_temp_artifact(
                plaintext=secret, encrypted_path=artifact,
                age_recipient=transfers[target]["recipient"], signing_keys=signing_keys,
            )
            if mirror.read_secure_temp_artifact(
                encrypted_path=artifact, age_identity=transfers[target]["identity"], signing_keys=signing_keys,
            ) != secret:
                raise AssertionError("receiving side could not read export")
            try:
                mirror.read_secure_temp_artifact(
                    encrypted_path=artifact, age_identity=transfers[source]["identity"], signing_keys=signing_keys,
                )
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("source identity could decrypt its export")
            before = artifact.read_bytes()
            original_handoff = mirror.run_command_with_fifo_input
            def replace_after_verification(*args: object, **kwargs: object) -> bytes:
                artifact.write_bytes(b"replaced after signature check")
                return original_handoff(*args, **kwargs)
            with patch.object(mirror, "run_command_with_fifo_input", side_effect=replace_after_verification):
                if mirror.read_secure_temp_artifact(
                    encrypted_path=artifact, age_identity=transfers[target]["identity"], signing_keys=signing_keys,
                ) != secret:
                    raise AssertionError("decryption reopened an unverified file")
            artifact.write_bytes(before)
            try:
                mirror.encrypt_bytes(secret, artifact, "invalid-recipient")
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("invalid recipient was accepted")
            if artifact.read_bytes() != before:
                raise AssertionError("failed encryption replaced a committed artifact")
            modified = bytearray(before)
            modified[-1] ^= 1
            artifact.write_bytes(modified)
            with patch.object(mirror, "run_command_with_fifo_input", side_effect=AssertionError("decrypted before verification")):
                try:
                    mirror.read_secure_temp_artifact(
                        encrypted_path=artifact, age_identity=transfers[target]["identity"], signing_keys=signing_keys,
                    )
                except InvalidSignature:
                    pass
                else:
                    raise AssertionError("modified export was accepted")
        for path in run_temp_dir.rglob("*"):
            if path.is_file() and path.suffix != ".sig":
                data = path.read_bytes()
                if not data.startswith(b"age-encryption.org/v1\n"):
                    raise AssertionError(f"non-age file written: {path.name}")
                for marker in (secret, b"Sensitive Screenshot", b"PRIVATE KEY", b"synthetic-config-secret"):
                    if marker in data:
                        raise AssertionError(f"plaintext written: {path.name}")
    test_keychain_lifecycle()
    print("age temp encryption test passed")


def test_config_and_logs(root: Path, material: dict[str, str]) -> None:
    disabled_dir = root / "disabled-logs"
    with patch.object(mirror, "config_age_identity", side_effect=AssertionError("disabled logger accessed identity storage")):
        disabled = mirror.RunLogger(disabled_dir, "unused", enabled=False)
        disabled.write("event", password="synthetic-config-secret")
    if disabled_dir.exists():
        raise AssertionError("disabled logger created files")
    config = root / "config.json.age"
    original = {"global": {"keepass_password": "synthetic-config-secret"}}
    mirror.save_config_file(config, mirror.json.dumps(original).encode(), material["identity"])
    if mirror.load_config_file(str(config)) != original:
        raise AssertionError("persistent config did not round trip")
    logger = mirror.RunLogger(root / "logs", "unused")
    logger.write("start", password="synthetic-config-secret")
    logger.write("complete")
    records = mirror.decrypt_age_file(logger.path, material["identity"]).splitlines()
    if len(records) != 2:
        raise AssertionError("encrypted log lost records")
    before = config.read_bytes()
    try:
        mirror.save_config_file(config, b"invalid JSON", material["identity"])
    except ValueError:
        pass
    else:
        raise AssertionError("invalid config was accepted")
    if config.read_bytes() != before:
        raise AssertionError("invalid config overwrote existing config")
    modified = bytearray(before)
    modified[-1] ^= 1
    config.write_bytes(modified)
    try:
        mirror.load_config_file(str(config))
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("tampered config was accepted")
    config.write_bytes(before)
    first = root / "first.json.age"
    if mirror.load_config_file(str(first)) != {} or not first.exists():
        raise AssertionError("first launch did not create encrypted config")
    wrong = mirror.generate_age_identity()["identity"]
    with patch.dict(os.environ, {"MIRRORVAULT_CONFIG_IDENTITY": wrong}):
        try:
            mirror.load_config_file(str(config))
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("config accepted the wrong identity")


def test_keychain_lifecycle() -> None:
    keychain = Mock()
    keychain.SecKeychainFindGenericPassword.return_value = -25300
    keychain.SecKeychainAddGenericPassword.return_value = 0
    with patch.dict(os.environ, {}, clear=True), patch.object(mirror.sys, "platform", "darwin"), \
            patch.object(mirror.ctypes, "CDLL", return_value=keychain):
        # Keep the command search path while excluding any externally supplied identity.
        with patch.dict(os.environ, {"PATH": os.defpath + ":/usr/local/bin:/opt/homebrew/bin"}):
            identity = mirror.config_age_identity(create=True)
            encoded = identity.encode()
            stored = keychain.SecKeychainAddGenericPassword.call_args.args
            if stored[6] != encoded:
                raise AssertionError("Keychain did not receive the generated identity")
            buffer = ctypes.create_string_buffer(encoded)
            def found(*args: object) -> int:
                ctypes.cast(args[5], ctypes.POINTER(ctypes.c_uint32))[0] = len(encoded)
                ctypes.cast(args[6], ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buffer)
                return 0
            keychain.SecKeychainFindGenericPassword.side_effect = found
            if mirror.config_age_identity(create=False) != identity:
                raise AssertionError("Keychain identity was not reused")
            keychain.SecKeychainItemFreeContent.assert_called_once()
            keychain.SecKeychainFindGenericPassword.side_effect = None
            keychain.SecKeychainFindGenericPassword.return_value = -25293
            try:
                mirror.config_age_identity(create=True)
            except RuntimeError:
                pass
            else:
                raise AssertionError("Keychain refusal was ignored")
            keychain.SecKeychainAddGenericPassword.assert_called_once()
            keychain.SecKeychainFindGenericPassword.return_value = -25300
            try:
                mirror.config_age_identity(create=False)
            except RuntimeError:
                pass
            else:
                raise AssertionError("missing existing identity was regenerated")
            keychain.SecKeychainAddGenericPassword.assert_called_once()


if __name__ == "__main__":
    try:
        main()
    except (Exception, subprocess.CalledProcessError) as exc:
        print(f"age temp encryption test failed: {exc}", file=sys.stderr)
        raise
