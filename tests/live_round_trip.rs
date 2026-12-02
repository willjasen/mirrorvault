#![cfg(unix)]

use keepass::{Database, DatabaseKey, db::fields};
use serde_json::Value;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSWORD: &str = "synthetic-live-roundtrip-password";
const BACKUP_PASSWORD: &str = "synthetic-live-roundtrip-backup-password";
const TITLE: &str = "Synthetic Rust live round-trip";
const USERNAME: &str = "synthetic-rust-user";
const ATTACHMENT: &[u8] = b"Synthetic Rust live attachment";

fn require(url: &str) {
    let parsed = url::Url::parse(url).unwrap();
    let host = parsed.host_str().unwrap_or("");
    assert_eq!(parsed.scheme(), "https");
    assert!(parsed.port().is_some());
    assert!(matches!(
        host,
        "localhost" | "127.0.0.1" | "host.docker.internal"
    ));
}

fn run(args: &[&str], bw: &str) -> Output {
    let binary = std::env::var("MIRRORVAULT_TEST_BINARY")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_mirrorvault").to_string());
    let mut command = Command::new(binary);
    command.args(args).env("BW_CLI", bw);
    if let Ok(session) = std::env::var("BW_SESSION") {
        command.env("BW_SESSION", session);
    }
    command.output().unwrap()
}

fn save_database(path: &Path, database: &mut Database) {
    database
        .save(
            &mut File::create(path).unwrap(),
            DatabaseKey::new().with_password(PASSWORD),
        )
        .unwrap();
}

fn bw_json(bw: &str, args: &[&str]) -> Value {
    let output = Command::new(bw)
        .args(args)
        .env(
            "BW_SESSION",
            std::env::var("BW_SESSION").expect("BW_SESSION must be set"),
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
#[ignore = "requires a disposable local HTTPS Vaultwarden instance and unlocked Bitwarden CLI"]
fn rust_live_round_trip_import_attachment_and_preserve_destinations() {
    let url = std::env::var("VAULTWARDEN_TEST_URL").unwrap_or_default();
    require(&url);
    let bw = std::env::var("BW_CLI").unwrap_or_else(|_| "bw".to_string());
    assert!(std::env::var_os("BW_SESSION").is_some());

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("synthetic-source.kdbx");
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, TITLE);
        entry.set_unprotected(fields::USERNAME, USERNAME);
        entry.set_protected(fields::PASSWORD, "synthetic-live-password");
        entry.set_unprotected(fields::URL, "https://example.invalid");
        entry.add_attachment(
            "opaque-synthetic-attachment",
            keepass::db::Value::protected(ATTACHMENT.to_vec()),
        );
    }
    save_database(&source, &mut database);

    let temp = root.path().join("temp");
    let keys = root.path().join("keys");
    let config = root.path().join("config.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "global": {
                "mode": "keepass_to_vaultwarden",
                "vaultwarden_url": url,
                "bw_cli": bw,
                "temp_dir": temp,
                "key_dir": keys
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let passkey_source = root.path().join("passkey.kdbx");
    let mut passkey_database = Database::new();
    {
        let mut root = passkey_database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "Synthetic unsupported passkey");
        entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", "synthetic-credential-id");
        entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", "synthetic-not-a-real-key");
    }
    save_database(&passkey_source, &mut passkey_database);
    let before_passkey = bw_json(&bw, &["list", "items", "--raw"]);
    let output = run(
        &[
            "--dry-run",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            passkey_source.to_str().unwrap(),
            "--password",
            PASSWORD,
        ],
        &bw,
    );
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["databases"][0]["summary"]["with_passkeys"], 1);
    for route in ["--bw-cli", "--bw-attachments"] {
        let output = run(
            &[
                route,
                "--config-file",
                config.to_str().unwrap(),
                "--db",
                passkey_source.to_str().unwrap(),
                "--password",
                PASSWORD,
                "--vault-url",
                &url,
            ],
            &bw,
        );
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.to_lowercase().contains("passkey"));
        assert!(!stderr.contains("synthetic-not-a-real-key"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-not-a-real-key"));
        assert_eq!(bw_json(&bw, &["list", "items", "--raw"]), before_passkey);
        assert!(!temp.exists() || fs::read_dir(&temp).unwrap().next().is_none());
    }

    let output = run(
        &[
            "--bw-cli",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            source.to_str().unwrap(),
            "--password",
            PASSWORD,
            "--vault-url",
            &url,
        ],
        &bw,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run(
        &[
            "--bw-attachments",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            source.to_str().unwrap(),
            "--password",
            PASSWORD,
            "--vault-url",
            &url,
        ],
        &bw,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let items = bw_json(&bw, &["list", "items", "--raw"]);
    let items = items.as_array().unwrap();
    let matched: Vec<&Value> = items
        .iter()
        .filter(|item| {
            item.get("name").and_then(Value::as_str) == Some(TITLE)
                && item.pointer("/login/username").and_then(Value::as_str) == Some(USERNAME)
        })
        .collect();
    assert_eq!(matched.len(), 1);
    assert_eq!(
        matched[0]
            .pointer("/login/password")
            .and_then(Value::as_str),
        Some("synthetic-live-password")
    );
    assert_eq!(
        matched[0]
            .pointer("/login/uris/0/uri")
            .and_then(Value::as_str),
        Some("https://example.invalid")
    );
    let attachments = matched[0]["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0]["fileName"], "opaque-synthetic-attachment");
    let downloaded = Command::new(&bw)
        .args([
            "get",
            "attachment",
            attachments[0]["id"].as_str().unwrap(),
            "--itemid",
            matched[0]["id"].as_str().unwrap(),
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(downloaded.status.success());
    assert_eq!(downloaded.stdout, ATTACHMENT);

    for populated in [false, true] {
        let destination = root.path().join(if populated {
            "populated.kdbx"
        } else {
            "empty.kdbx"
        });
        let mut existing = Database::new();
        if populated {
            let mut root = existing.root_mut();
            root.add_entry()
                .set_unprotected(fields::TITLE, "KeePass-only live sentinel");
        }
        save_database(&destination, &mut existing);
        let before = fs::read(&destination).unwrap();

        let output = run(
            &[
                "--vaultwarden-to-keepass",
                "--config-file",
                config.to_str().unwrap(),
                "--password",
                BACKUP_PASSWORD,
                "--backup-db",
                destination.to_str().unwrap(),
                "--output-dir",
                root.path().join("backups").to_str().unwrap(),
                "--vault-url",
                &url,
            ],
            &bw,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(&destination).unwrap(), before);

        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let backup = PathBuf::from(report["databases"][0]["planned_backup"].as_str().unwrap());
        assert_ne!(backup, destination);
        assert!(backup.exists());
        let restored = mirrorvault::keepass::open_database(&backup, BACKUP_PASSWORD, None).unwrap();
        let root_group = restored.root();
        let entries: Vec<_> = root_group
            .entries()
            .filter(|entry| entry.get_title() == Some(TITLE))
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].get_username(), Some(USERNAME));
        assert_eq!(entries[0].get_password(), Some("synthetic-live-password"));
        assert_eq!(entries[0].get_url(), Some("https://example.invalid"));
        let restored_attachments: Vec<_> = entries[0].attachments_named().collect();
        assert_eq!(restored_attachments.len(), 1);
        assert_eq!(restored_attachments[0].0, "opaque-synthetic-attachment");
        assert_eq!(restored_attachments[0].1.get(), ATTACHMENT);
        assert!(fs::read_dir(&temp).unwrap().next().is_none());
    }
}
