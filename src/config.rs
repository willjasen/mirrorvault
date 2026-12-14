use crate::security;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub global: BTreeMap<String, Value>,
    #[serde(default)]
    pub keepass_databases: Vec<BTreeMap<String, Value>>,
}

pub fn load_config(path: &Path) -> Result<Config> {
    security::validate_untrusted_path(path)?;
    if path.extension().is_none_or(|extension| extension != "age") {
        bail!(
            "Configuration must be age-encrypted (.age); use --encrypt-config with JSON on stdin."
        );
    }
    let identity = security::config_age_identity(!path.try_exists()?)?;
    load_config_with_identity(path, &identity)
}

fn load_config_with_identity(path: &Path, identity: &str) -> Result<Config> {
    if !path.try_exists()? {
        save_config(path, b"{}", identity)?;
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect config {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("The configuration path must be a regular file, not a symlink.");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("could not restrict config {}", path.display()))?;
    }

    let data = security::decrypt_file(path, identity)
        .context("could not decrypt config; plaintext config is forbidden")?;
    parse_config(&data)
}

pub fn save_config(path: &Path, data: &[u8], identity: &str) -> Result<()> {
    security::validate_untrusted_path(path)?;
    if path.extension().is_none_or(|extension| extension != "age") {
        bail!("Encrypted configuration must have an .age extension.");
    }
    parse_config(data)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            bail!("The configuration path must be a regular file, not a symlink.");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("could not inspect config destination"),
    }
    security::encrypt_bytes(data, path, &security::age_recipient(identity)?)
}

pub fn load_config_from_stdin() -> Result<Config> {
    load_config_from_reader(std::io::stdin().lock())
}

fn load_config_from_reader<R: Read>(mut reader: R) -> Result<Config> {
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .context("could not read config from stdin")?;
    parse_config(&data)
}

fn parse_config(data: &[u8]) -> Result<Config> {
    let document: Value = serde_json::from_slice(data).context("could not parse config JSON")?;
    if !document.is_object() {
        bail!("Configuration must be a JSON object.");
    }
    let mut config: Config =
        serde_json::from_value(document.clone()).context("could not parse config fields")?;
    if let Some(object) = document.as_object() {
        if object.get("global").is_none() {
            config.global = object.clone().into_iter().collect();
        } else if config.keepass_databases.is_empty() {
            let database_keys = [
                "keepass_path",
                "keepass_paths",
                "keepass_password",
                "keepass_key_file",
                "keepass_backup_path",
                "vaultwarden_organization_name",
                "vaultwarden_organization_id",
            ];
            let legacy: BTreeMap<_, _> = database_keys
                .iter()
                .filter_map(|key| {
                    object
                        .get(*key)
                        .filter(|value| !value.is_null() && *value != "")
                        .map(|value| ((*key).to_string(), value.clone()))
                })
                .collect();
            if !legacy.is_empty() {
                config.keepass_databases.push(legacy);
            }
        }
    }
    Ok(config)
}

pub fn value(config: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    config.get(key).and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

pub fn database_value(
    database: &BTreeMap<String, Value>,
    global: &BTreeMap<String, Value>,
    key: &str,
) -> Option<String> {
    value(database, key).or_else(|| value(global, key))
}

pub fn list_value(config: &BTreeMap<String, Value>, keys: &[&str]) -> Vec<String> {
    let Some(value) = keys.iter().find_map(|key| {
        config
            .get(*key)
            .filter(|value| !value.is_null() && *value != "")
    }) else {
        return Vec::new();
    };

    match value {
        Value::Array(values) => values.iter().filter_map(scalar_value).collect(),
        value => scalar_value(value).into_iter().collect(),
    }
}

fn scalar_value(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

pub fn configured_databases(config: &Config) -> Vec<BTreeMap<String, Value>> {
    if !config.keepass_databases.is_empty() {
        return config.keepass_databases.clone();
    }

    let keys = [
        "keepass_path",
        "keepass_paths",
        "keepass_password",
        "keepass_key_file",
        "keepass_backup_path",
        "vaultwarden_organization_name",
        "vaultwarden_organization_id",
    ];
    let legacy: BTreeMap<_, _> = keys
        .iter()
        .filter_map(|key| {
            config
                .global
                .get(*key)
                .filter(|value| !value.is_null() && *value != "")
                .map(|value| ((*key).to_string(), value.clone()))
        })
        .collect();
    if legacy.is_empty() {
        Vec::new()
    } else {
        vec![legacy]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    #[cfg(unix)]
    fn config_is_restricted_to_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json.age");
        let (identity, _) = security::generate_age_identity().unwrap();
        save_config(&path, br#"{"global":{},"keepass_databases":[]}"#, &identity).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        load_config_with_identity(&path, &identity).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn symlinks_are_rejected() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target.json.age");
            let link = dir.path().join("linked.json.age");
            let (identity, _) = security::generate_age_identity().unwrap();
            save_config(&target, br#"{"global":{}}"#, &identity).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(load_config_with_identity(&link, &identity).is_err());
            assert!(save_config(&link, b"{}", &identity).is_err());
        }
    }

    #[test]
    fn config_can_be_read_from_stdin_without_a_file() {
        let config = load_config_from_reader(std::io::Cursor::new(
            br#"{"global":{"mode":"keepass_to_vaultwarden"},"keepass_databases":[]}"#,
        ))
        .unwrap();
        assert_eq!(
            value(&config.global, "mode").as_deref(),
            Some("keepass_to_vaultwarden")
        );
    }

    #[test]
    fn configured_path_lists_and_per_database_settings_are_preserved() {
        let config: Config = serde_json::from_str(
            r#"{
                "global":{"keepass_password":"global"},
                "keepass_databases":[
                    {"keepass_paths":["one.kdbx","two.kdbx"],"keepass_password":"first"},
                    {"keepass_path":"three.kdbx"}
                ]
            }"#,
        )
        .unwrap();
        let databases = configured_databases(&config);
        assert_eq!(databases.len(), 2);
        assert_eq!(
            list_value(&databases[0], &["keepass_paths", "keepass_path"]),
            ["one.kdbx", "two.kdbx"]
        );
        assert_eq!(
            database_value(&databases[0], &config.global, "keepass_password").as_deref(),
            Some("first")
        );
        assert_eq!(
            database_value(&databases[1], &config.global, "keepass_password").as_deref(),
            Some("global")
        );
    }

    #[test]
    fn legacy_root_configuration_is_supported() {
        let config =
            parse_config(br#"{"mode":"keepass-to-bw","keepass_paths":["one.kdbx","two.kdbx"]}"#)
                .unwrap();
        assert_eq!(
            value(&config.global, "mode").as_deref(),
            Some("keepass-to-bw")
        );
        let databases = configured_databases(&config);
        assert_eq!(
            list_value(&databases[0], &["keepass_paths", "keepass_path"]),
            ["one.kdbx", "two.kdbx"]
        );
    }

    #[test]
    fn top_level_legacy_database_fields_survive_nested_globals() {
        let config = parse_config(
            br#"{
                "global":{"mode":"keepass_to_vaultwarden"},
                "keepass_path":"legacy.kdbx",
                "keepass_password":"legacy-password"
            }"#,
        )
        .unwrap();
        let databases = configured_databases(&config);
        assert_eq!(databases.len(), 1);
        assert_eq!(
            value(&databases[0], "keepass_password").as_deref(),
            Some("legacy-password")
        );
    }

    #[test]
    fn encrypted_config_round_trip_rejects_wrong_keys_and_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json.age");
        let (identity, _) = security::generate_age_identity().unwrap();
        let (wrong_identity, _) = security::generate_age_identity().unwrap();
        let secret = b"synthetic-config-secret";
        save_config(
            &path,
            br#"{"global":{"keepass_password":"synthetic-config-secret"}}"#,
            &identity,
        )
        .unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        let config = load_config_with_identity(&path, &identity).unwrap();
        assert_eq!(
            value(&config.global, "keepass_password").as_deref(),
            Some("synthetic-config-secret")
        );
        assert!(load_config_with_identity(&path, &wrong_identity).is_err());
        let mut modified = bytes.clone();
        *modified.last_mut().unwrap() ^= 1;
        fs::write(&path, modified).unwrap();
        assert!(load_config_with_identity(&path, &identity).is_err());
        assert!(save_config(&path, b"{invalid", &identity).is_err());
        assert!(load_config(&dir.path().join("config.json")).is_err());
        let first_launch = dir.path().join("first.json.age");
        assert!(
            load_config_with_identity(&first_launch, &identity)
                .unwrap()
                .global
                .is_empty()
        );
        assert!(
            fs::read(first_launch)
                .unwrap()
                .starts_with(b"age-encryption.org/v1\n")
        );
    }
}
