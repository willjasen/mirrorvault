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
    if !path.exists() {
        return Ok(Config::default());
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

    let data =
        fs::read(path).with_context(|| format!("could not read config {}", path.display()))?;
    parse_config(&data, &path.display().to_string())
}

pub fn load_config_from_stdin() -> Result<Config> {
    load_config_from_reader(std::io::stdin().lock())
}

fn load_config_from_reader<R: Read>(mut reader: R) -> Result<Config> {
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .context("could not read config from stdin")?;
    parse_config(&data, "stdin")
}

fn parse_config(data: &[u8], source: &str) -> Result<Config> {
    let document: Value =
        serde_json::from_slice(data).with_context(|| format!("could not parse config {source}"))?;
    let mut config: Config = serde_json::from_value(document.clone())
        .with_context(|| format!("could not parse config {source}"))?;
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
        let path = dir.path().join("config.json");
        fs::write(&path, r#"{"global":{},"keepass_databases":[]}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        load_config(&path).unwrap();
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
            let target = dir.path().join("target.json");
            let link = dir.path().join("linked.json");
            fs::write(&target, r#"{"global":{}}"#).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(load_config(&link).is_err());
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
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(
            &path,
            r#"{"mode":"keepass-to-bw","keepass_paths":["one.kdbx","two.kdbx"]}"#,
        )
        .unwrap();
        let config = load_config(&path).unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(
            &path,
            r#"{
                "global":{"mode":"keepass_to_vaultwarden"},
                "keepass_path":"legacy.kdbx",
                "keepass_password":"legacy-password"
            }"#,
        )
        .unwrap();
        let config = load_config(&path).unwrap();
        let databases = configured_databases(&config);
        assert_eq!(databases.len(), 1);
        assert_eq!(
            value(&databases[0], "keepass_password").as_deref(),
            Some("legacy-password")
        );
    }
}
