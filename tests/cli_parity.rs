#![cfg(unix)]

use keepass::{Database, DatabaseKey, db::fields};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::process::{Command, Output};

const PASSWORD: &str = "synthetic-test-password";

fn save_database(path: &Path, database: &mut Database) {
    database
        .save(
            &mut File::create(path).unwrap(),
            DatabaseKey::new().with_password(PASSWORD),
        )
        .unwrap();
}

fn run(args: &[&str], password: &str) -> Output {
    let (identity, _) = mirrorvault::security::generate_age_identity().unwrap();
    if let Some(config_file) = args
        .windows(2)
        .find(|pair| pair[0] == "--config-file")
        .map(|pair| Path::new(pair[1]))
    {
        let config = json!({"global": {"keepass_password": password}});
        mirrorvault::config::save_config(
            config_file,
            &serde_json::to_vec(&config).unwrap(),
            &identity,
        )
        .unwrap();
    }
    Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
        .args(args)
        .env("MIRRORVAULT_CONFIG_IDENTITY", identity)
        .env_remove("BW_SESSION")
        .output()
        .unwrap()
}

#[test]
fn dry_run_reports_nested_data_and_passkeys_without_disclosing_values() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source.kdbx");
    let mut database = Database::new();
    {
        let mut parent = database.root_mut();
        let mut group = parent.add_group();
        group.name = "Synthetic group".into();
        let mut entry = group.add_entry();
        entry.set_unprotected(fields::TITLE, "Synthetic title");
        entry.set_protected(fields::PASSWORD, "synthetic-current-secret");
        entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", "synthetic-private-value");
        entry.add_attachment(
            "synthetic-attachment",
            keepass::db::Value::protected(b"synthetic attachment content".to_vec()),
        );
        entry.edit_tracking(|entry| {
            entry.set_protected(fields::PASSWORD, "synthetic-new-secret");
        });
    }
    save_database(&path, &mut database);
    let output = run(
        &[
            "--db",
            path.to_str().unwrap(),
            "--config-file",
            root.path().join("missing.json.age").to_str().unwrap(),
            "--vault-url",
            "http://invalid.example.invalid",
            "--dry-run",
        ],
        PASSWORD,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let summary = &report["databases"][0]["summary"];
    assert_eq!(summary["count"], 1);
    assert_eq!(summary["with_passkeys"], 1);
    assert_eq!(summary["with_attachments"], 1);
    assert_eq!(summary["with_history"], 1);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("\"event\":\"run_started\""));
    assert!(stderr.contains("\"event\":\"run_completed\""));
    assert!(!stderr.contains("synthetic-"));
    for secret in [
        "Synthetic title",
        "synthetic-private-value",
        "synthetic-new-secret",
        "synthetic attachment content",
    ] {
        assert!(!stdout.contains(secret));
    }
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);

    let output = run(
        &[
            "--db",
            path.to_str().unwrap(),
            "--config-file",
            root.path().join("other.json.age").to_str().unwrap(),
            "--vault-url",
            "http://invalid.example.invalid",
            "--bw-cli",
        ],
        PASSWORD,
    );
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("\"event\":\"run_failed\""));
    assert!(error.contains("No Vaultwarden changes were made"));
    assert!(!error.contains("synthetic-private-value"));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 3);
}

#[test]
fn cli_help_does_not_advertise_secret_arguments() {
    let output = Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(!help.contains("--password"));
    assert!(!help.contains("--api-key"));
}

#[test]
fn cli_rejects_secret_arguments() {
    for argument in ["--password", "--api-key"] {
        let output = Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
            .arg(argument)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(argument));
    }
}

#[test]
fn mutation_modes_reject_dry_run_before_reading_input() {
    for mode in ["--bw-cli", "--bw-attachments"] {
        let output = run(&[mode, "--dry-run"], "");
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be combined"));
    }
}

#[test]
fn config_cli_never_persists_plaintext_and_preserves_config_on_invalid_input() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("config.json.age");
    let (identity, _) = mirrorvault::security::generate_age_identity().unwrap();
    let invoke = |data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
            .arg("--encrypt-config")
            .arg("--config-file")
            .arg(&path)
            .env("MIRRORVAULT_CONFIG_IDENTITY", &identity)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let secret = b"synthetic-config-cli-secret";
    assert!(
        invoke(br#"{"global":{"keepass_password":"synthetic-config-cli-secret"}}"#)
            .status
            .success()
    );
    let ciphertext = fs::read(&path).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    assert!(
        !ciphertext
            .windows(secret.len())
            .any(|window| window == secret)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(
            &mirrorvault::security::decrypt_file(&path, &identity).unwrap()
        )
        .unwrap()["global"]["keepass_password"],
        "synthetic-config-cli-secret"
    );
    assert!(!invoke(b"{invalid JSON").status.success());
    assert_eq!(fs::read(&path).unwrap(), ciphertext);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn web_storage_identity_handoff_is_native_and_creates_no_files() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
        .arg("--generate-age-identity")
        .current_dir(root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let identity = String::from_utf8(output.stdout).unwrap();
    assert!(
        mirrorvault::security::age_recipient(&identity)
            .unwrap()
            .starts_with("age1pq1")
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

// These tests use native Rust age encryption and a synthetic local-only Bitwarden CLI.
#[test]
fn reverse_backup_cleans_staging_and_preserves_existing_databases() {
    let root = tempfile::tempdir().unwrap();
    let bw = root.path().join("mock-bw");
    fs::write(
        &bw,
        r#"#!/bin/sh
case "$1 $2" in
  "status ") printf '%s' "$TEST_STATUS" ;;
  "--raw export") printf '%s' "$TEST_EXPORT" ;;
  "list items") printf '%s' "$TEST_ITEMS" ;;
  "get attachment")
    if [ "$TEST_FAIL_DOWNLOAD" = 1 ]; then exit 1; fi
    printf '%s' "$TEST_ATTACHMENT" ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o700)).unwrap();
    let temp = root.path().join("temp");
    let config = root.path().join("config.json.age");
    let (config_identity, _) = mirrorvault::security::generate_age_identity().unwrap();
    mirrorvault::config::save_config(
        &config,
        &serde_json::to_vec(&json!({"global": {
            "bw_cli": bw,
            "temp_dir": temp,
            "key_dir": root.path().join("keys"),
            "keepass_password": PASSWORD
        }}))
        .unwrap(),
        &config_identity,
    )
    .unwrap();

    let export = json!({
        "folders": [{"id":"folder-1","name":"Personal/Email"}],
        "items": [{"id":"item-1","type":1,"name":"Synthetic login","folderId":"folder-1",
            "login":{"username":"synthetic-user","password":"synthetic-secret",
                "uris":[{"uri":"https://example.invalid"}]}}]
    });
    let items =
        json!([{"id":"item-1","attachments":[{"id":"attachment-1","fileName":"fixture.txt"}]}]);
    let invoke = |destination: &Path, dry_run: bool, fail_download: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mirrorvault"));
        command
            .args(["--vaultwarden-to-keepass", "--config-file"])
            .arg(&config)
            .arg("--backup-db")
            .arg(destination)
            .arg("--output-dir")
            .arg(root.path().join("output"))
            .env("BW_SESSION", "synthetic-session")
            .env("MIRRORVAULT_CONFIG_IDENTITY", &config_identity)
            .env(
                "TEST_STATUS",
                r#"{"status":"unlocked","serverUrl":"https://localhost"}"#,
            )
            .env("TEST_EXPORT", export.to_string())
            .env("TEST_ITEMS", items.to_string())
            .env("TEST_ATTACHMENT", "synthetic attachment content")
            .env("TEST_FAIL_DOWNLOAD", if fail_download { "1" } else { "0" });
        if dry_run {
            command.arg("--dry-run");
        }
        command.output().unwrap()
    };

    for populated in [false, true] {
        let destination = root.path().join(if populated {
            "populated.kdbx"
        } else {
            "empty.kdbx"
        });
        let mut original = Database::new();
        if populated {
            original
                .root_mut()
                .add_entry()
                .set_unprotected(fields::TITLE, "KeePass-only sentinel");
        }
        save_database(&destination, &mut original);
        let before = fs::read(&destination).unwrap();
        let error = mirrorvault::keepass::backup_vaultwarden_to_keepass(
            &export,
            &destination,
            PASSWORD,
            None,
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(&destination).unwrap(), before);

        let output = invoke(&destination, true, true);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["databases"][0]["summary"]["attachments"], 1);
        assert!(!Path::new(result["databases"][0]["planned_backup"].as_str().unwrap()).exists());
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);

        let output = invoke(&destination, false, true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("attachment download failed"));
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
        assert_eq!(fs::read(&destination).unwrap(), before);

        let output = invoke(&destination, false, false);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let backup_path = Path::new(result["databases"][0]["planned_backup"].as_str().unwrap());
        assert_ne!(backup_path, destination);
        assert_eq!(fs::read(&destination).unwrap(), before);
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
        let backup = mirrorvault::keepass::open_database(backup_path, PASSWORD, None).unwrap();
        let root_group = backup.root();
        let personal = root_group.groups().find(|g| g.name == "Personal").unwrap();
        let email = personal.groups().find(|g| g.name == "Email").unwrap();
        let entry = email.entries().next().unwrap();
        assert_eq!(entry.get_title(), Some("Synthetic login"));
        assert_eq!(entry.get_username(), Some("synthetic-user"));
        assert_eq!(entry.get_password(), Some("synthetic-secret"));
        let (name, attachment) = entry.attachments_named().next().unwrap();
        assert_eq!(name, "fixture.txt");
        assert_eq!(attachment.get(), b"synthetic attachment content");
    }
}

#[test]
fn reverse_backup_rejects_hostile_identifiers_before_attachment_download() {
    let root = tempfile::tempdir().unwrap();
    let bw = root.path().join("mock-bw");
    let marker = root.path().join("download-attempted");
    fs::write(
        &bw,
        r#"#!/bin/sh
case "$1 $2" in
  "status ") printf '%s' '{"status":"unlocked","serverUrl":"https://localhost"}' ;;
  "--raw export") printf '%s' "$TEST_EXPORT" ;;
  "list items") printf '%s' "$TEST_ITEMS" ;;
  "get attachment") touch "$TEST_MARKER"; exit 1 ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&bw, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.path().join("config.json.age");
    let temp = root.path().join("temp");
    let (identity, _) = mirrorvault::security::generate_age_identity().unwrap();
    mirrorvault::config::save_config(
        &config,
        &serde_json::to_vec(&json!({"global": {
            "bw_cli": bw,
            "temp_dir": temp,
            "key_dir": root.path().join("keys"),
            "keepass_password": PASSWORD
        }}))
        .unwrap(),
        &identity,
    )
    .unwrap();

    for (item_id, attachment_id, expected) in [
        ("item-1", "--help", "attachment"),
        ("--help", "attachment-1", "item"),
    ] {
        let export = json!({"folders": [], "items": [{
            "id": item_id, "type": 1, "name": "Synthetic", "login": {}
        }]});
        let items = json!([{"id": item_id, "attachments": [{
            "id": attachment_id, "fileName": "fixture.txt"
        }]}]);
        let output = Command::new(env!("CARGO_BIN_EXE_mirrorvault"))
            .args(["--vaultwarden-to-keepass", "--config-file"])
            .arg(&config)
            .arg("--backup-db")
            .arg(root.path().join("backup.kdbx"))
            .env("BW_SESSION", "synthetic-session")
            .env("MIRRORVAULT_CONFIG_IDENTITY", &identity)
            .env("TEST_EXPORT", export.to_string())
            .env("TEST_ITEMS", items.to_string())
            .env("TEST_MARKER", &marker)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains(&format!("Invalid Vaultwarden {expected} identifier"))
        );
        assert!(!marker.exists());
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
    }
}
