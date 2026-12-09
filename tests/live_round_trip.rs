#![cfg(unix)]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use keepass::{Database, DatabaseKey, db::fields};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSWORD: &str = "synthetic-live-roundtrip-password";
const BACKUP_PASSWORD: &str = "synthetic-live-roundtrip-backup-password";
const TITLE: &str = "Synthetic Rust live round-trip";
const USERNAME: &str = "synthetic-rust-user";
const ATTACHMENT: &[u8] = b"Synthetic Rust live attachment";
const ATTACHMENT_NAME: &str = "Synthetic résumé_日本語.bin";
const FIXTURE_KEY_VALUE: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmr4GQQjerojFuf0ZouOuUllMvAwxZSZAfB6gwDYcLiehRANCAAT0WR5zVSp6ieusvjkLkzaGc7fjGBmwpiuLPxR_d-ZjqMI9L2DKh-takp6wGt2x0n4jzr1KA352NZg0vjZX9CHh";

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

fn run(args: &[&str], bw: &str, password: &str) -> Output {
    let identity = test_config_identity();
    let config_file = args
        .windows(2)
        .find(|pair| pair[0] == "--config-file")
        .map(|pair| Path::new(pair[1]))
        .unwrap();
    let config_data = mirrorvault::security::decrypt_file(config_file, identity).unwrap();
    let mut config: Value = serde_json::from_slice(&config_data).unwrap();
    config
        .as_object_mut()
        .unwrap()
        .entry("global")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .unwrap()
        .insert("keepass_password".to_string(), json!(password));
    mirrorvault::config::save_config(config_file, &serde_json::to_vec(&config).unwrap(), identity)
        .unwrap();

    let binary = std::env::var("MIRRORVAULT_TEST_BINARY")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_mirrorvault").to_string());
    let mut command = Command::new(binary);
    command.args(args).env("BW_CLI", bw);
    command.env("MIRRORVAULT_CONFIG_IDENTITY", identity);
    if let Ok(session) = std::env::var("BW_SESSION") {
        command.env("BW_SESSION", session);
    }

    command.output().unwrap()
}

fn test_config_identity() -> &'static str {
    static IDENTITY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    IDENTITY.get_or_init(|| mirrorvault::security::generate_age_identity().unwrap().0)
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

fn fixture_private_key_pem() -> String {
    let der = URL_SAFE_NO_PAD.decode(FIXTURE_KEY_VALUE).unwrap();
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

fn fixture_credential_id() -> String {
    URL_SAFE_NO_PAD.encode([
        0xa3, 0xe1, 0x5f, 0x8b, 0x27, 0xc1, 0x42, 0xae, 0x90, 0xcf, 0xa6, 0x15, 0xad, 0x87, 0x85,
        0x4f,
    ])
}

#[test]
#[ignore = "requires a disposable local HTTPS Vaultwarden instance and unlocked Bitwarden CLI"]
fn rust_live_round_trip_preserves_attachments_history_and_destinations() {
    println!("ROUNDTRIP_PROGRESS:fixtures");
    let url = std::env::var("VAULTWARDEN_TEST_URL").unwrap_or_default();
    require(&url);
    let bw = std::env::var("BW_CLI").unwrap_or_else(|_| "bw".to_string());
    assert!(std::env::var_os("BW_SESSION").is_some());

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("synthetic-source.kdbx");
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut folder = root.add_group();
        folder.name = "Synthetic live folder".into();
        let mut entry = folder.add_entry();
        entry.set_unprotected(fields::TITLE, TITLE);
        entry.set_unprotected(fields::USERNAME, USERNAME);
        entry.set_protected(fields::PASSWORD, "synthetic-previous-password");
        entry.set_unprotected(fields::URL, "https://example.invalid");
        entry.add_attachment(
            ATTACHMENT_NAME,
            keepass::db::Value::protected(ATTACHMENT.to_vec()),
        );
        entry.edit_tracking(|entry| {
            entry.set_protected(fields::PASSWORD, "synthetic-live-password");
        });
    }
    save_database(&source, &mut database);

    let temp = root.path().join("temp");
    let keys = root.path().join("keys");
    let config = root.path().join("config.json.age");
    mirrorvault::config::save_config(
        &config,
        &serde_json::to_vec(&serde_json::json!({
            "global": {
                "mode": "keepass_to_vaultwarden",
                "vaultwarden_url": url,
                "bw_cli": bw,
                "temp_dir": temp,
                "key_dir": keys
            }
        }))
        .unwrap(),
        test_config_identity(),
    )
    .unwrap();

    println!("ROUNDTRIP_PROGRESS:dry-run");
    let output = run(
        &[
            "--dry-run",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            source.to_str().unwrap(),
        ],
        &bw,
        PASSWORD,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["databases"][0]["summary"]["with_attachments"], 1);
    assert_eq!(report["databases"][0]["summary"]["with_history"], 1);

    let supported_passkey_source = root.path().join("supported-passkey.kdbx");
    let mut supported_passkey_database = Database::new();
    {
        let mut root = supported_passkey_database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "Synthetic supported passkey");
        entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", &fixture_credential_id());
        entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", fixture_private_key_pem());
        entry.set_unprotected("KPEX_PASSKEY_RELYING_PARTY", "localhost");
        entry.set_unprotected("KPEX_PASSKEY_USERNAME", "KPXC_BITWARDEN");
        entry.set_protected(
            "KPEX_PASSKEY_USER_HANDLE",
            "aTFtdmFnOHYtS2dxVEJ0by1rSFpLWGg0enlTVC1iUVJReDZ5czJXa3c2aw",
        );
    }
    save_database(&supported_passkey_source, &mut supported_passkey_database);
    println!("ROUNDTRIP_PROGRESS:supported-passkey");
    let supported_output = run(
        &[
            "--bw-cli",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            supported_passkey_source.to_str().unwrap(),
            "--vault-url",
            &url,
        ],
        &bw,
        PASSWORD,
    );
    assert!(
        supported_output.status.success(),
        "{}",
        String::from_utf8_lossy(&supported_output.stderr)
    );
    let supported_items = bw_json(&bw, &["list", "items", "--raw"]);
    let supported_match = supported_items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            item.get("name").and_then(Value::as_str) == Some("Synthetic supported passkey")
        })
        .expect("native passkey item should be imported");
    let credentials = supported_match
        .pointer("/login/fido2Credentials")
        .and_then(Value::as_array)
        .expect("native passkey credential should be present");
    assert_eq!(credentials.len(), 1);
    assert_eq!(
        credentials[0]["credentialId"],
        "a3e15f8b-27c1-42ae-90cf-a615ad87854f"
    );
    assert_eq!(credentials[0]["rpId"], "localhost");
    assert_eq!(credentials[0]["keyAlgorithm"], "ECDSA");
    assert_eq!(credentials[0]["keyCurve"], "P-256");

    let passkey_source = root.path().join("unsupported-passkey.kdbx");
    let mut passkey_database = Database::new();
    {
        let mut root = passkey_database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "Synthetic unsupported passkey");
        entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", "synthetic-credential-id");
        entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", "synthetic-not-a-real-key");
    }
    save_database(&passkey_source, &mut passkey_database);
    println!("ROUNDTRIP_PROGRESS:unsupported-passkey");
    let before_passkey = bw_json(&bw, &["list", "items", "--raw"]);
    let output = run(
        &[
            "--dry-run",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            passkey_source.to_str().unwrap(),
        ],
        &bw,
        PASSWORD,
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
                "--vault-url",
                &url,
            ],
            &bw,
            PASSWORD,
        );
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.to_lowercase().contains("passkey"));
        assert!(!stderr.contains("synthetic-not-a-real-key"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-not-a-real-key"));
        assert_eq!(bw_json(&bw, &["list", "items", "--raw"]), before_passkey);
        assert!(!temp.exists() || fs::read_dir(&temp).unwrap().next().is_none());
    }

    println!("ROUNDTRIP_PROGRESS:import");
    let output = run(
        &[
            "--bw-cli",
            "--config-file",
            config.to_str().unwrap(),
            "--db",
            source.to_str().unwrap(),
            "--vault-url",
            &url,
        ],
        &bw,
        PASSWORD,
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
            "--vault-url",
            &url,
        ],
        &bw,
        PASSWORD,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let attachment_report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(attachment_report["databases"][0]["uploaded"], 2);
    assert!(!temp.exists() || fs::read_dir(&temp).unwrap().next().is_none());

    println!("ROUNDTRIP_PROGRESS:attachment-recovery");
    let items = bw_json(&bw, &["list", "items", "--raw"]);
    let imported_items = items.as_array().unwrap();
    let matched: Vec<&Value> = imported_items
        .iter()
        .filter(|item| {
            item.get("name").and_then(Value::as_str) == Some(TITLE)
                && item.pointer("/login/username").and_then(Value::as_str) == Some(USERNAME)
        })
        .collect();
    assert_eq!(matched.len(), 1);
    let folder_id = matched[0]["folderId"]
        .as_str()
        .expect("imported login should retain its KeePass group");
    let folders = bw_json(&bw, &["list", "folders", "--raw"]);
    let folder_name = folders
        .as_array()
        .unwrap()
        .iter()
        .find(|folder| folder.get("id").and_then(Value::as_str) == Some(folder_id))
        .and_then(|folder| folder.get("name"))
        .and_then(Value::as_str)
        .expect("imported KeePass group should have a Vaultwarden folder")
        .to_string();
    assert_eq!(folder_name, "Synthetic live folder");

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
    let items = bw_json(&bw, &["list", "items", "--raw"]);
    let matched = items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| {
            item.get("name").and_then(Value::as_str) == Some(TITLE)
                && item.pointer("/login/username").and_then(Value::as_str) == Some(USERNAME)
        })
        .unwrap();
    let attachments = matched["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 2);
    let source_attachment = attachments
        .iter()
        .find(|attachment| attachment["fileName"] == ATTACHMENT_NAME)
        .unwrap();
    let downloaded = Command::new(&bw)
        .args([
            "get",
            "attachment",
            source_attachment["id"].as_str().unwrap(),
            "--itemid",
            matched["id"].as_str().unwrap(),
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(downloaded.status.success());
    assert_eq!(downloaded.stdout, ATTACHMENT);
    let history_attachment = attachments
        .iter()
        .find(|attachment| attachment["fileName"] == "keepass-history-1.json")
        .unwrap();
    let history = Command::new(&bw)
        .args([
            "get",
            "attachment",
            history_attachment["id"].as_str().unwrap(),
            "--itemid",
            matched["id"].as_str().unwrap(),
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(history.status.success());
    let history: Value = serde_json::from_slice(&history.stdout).unwrap();
    assert_eq!(history["schema_version"], 1);
    assert_eq!(history["title"], TITLE);
    assert!(
        history["history"][0]
            .to_string()
            .contains("synthetic-previous-password")
    );

    for populated in [false, true] {
        if populated {
            println!("ROUNDTRIP_PROGRESS:reverse-populated");
        } else {
            println!("ROUNDTRIP_PROGRESS:reverse-empty");
        }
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
                "--backup-db",
                destination.to_str().unwrap(),
                "--output-dir",
                root.path().join("backups").to_str().unwrap(),
                "--vault-url",
                &url,
            ],
            &bw,
            BACKUP_PASSWORD,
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
        let restored_folder = root_group
            .groups()
            .find(|group| group.name == folder_name)
            .expect("Vaultwarden folder should map back to a KeePass group");
        let entries: Vec<_> = restored_folder
            .entries()
            .filter(|entry| entry.get_title() == Some(TITLE))
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].get_username(), Some(USERNAME));
        assert_eq!(entries[0].get_password(), Some("synthetic-live-password"));
        assert_eq!(entries[0].get_url(), Some("https://example.invalid"));
        let restored_attachments: Vec<_> = entries[0].attachments_named().collect();
        assert_eq!(restored_attachments.len(), 2);
        let restored_source_attachment = restored_attachments
            .iter()
            .find(|(name, _)| *name == ATTACHMENT_NAME)
            .unwrap();
        assert_eq!(restored_source_attachment.1.get(), ATTACHMENT);
        let restored_history = restored_attachments
            .iter()
            .find(|(name, _)| *name == "keepass-history-1.json")
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(restored_history.1.get()).unwrap()["schema_version"],
            1
        );
        let passkeys: Vec<_> = root_group
            .entries()
            .filter(|entry| entry.get_title() == Some("Synthetic supported passkey"))
            .collect();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(
            passkeys[0]
                .fields
                .get("KPEX_PASSKEY_CREDENTIAL_ID")
                .map(|value| value.get().to_string())
                .as_deref(),
            Some(fixture_credential_id().as_str())
        );
        assert_eq!(
            passkeys[0]
                .fields
                .get("KPEX_PASSKEY_RELYING_PARTY")
                .map(|value| value.get().to_string())
                .as_deref(),
            Some("localhost")
        );
        assert_eq!(
            passkeys[0]
                .fields
                .get("KPEX_PASSKEY_KEY_ALGORITHM")
                .map(|value| value.get().to_string())
                .as_deref(),
            Some("ECDSA")
        );
        assert!(fs::read_dir(&temp).unwrap().next().is_none());
    }
}
