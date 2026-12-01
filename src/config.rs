use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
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
    serde_json::from_slice(&data)
        .with_context(|| format!("could not parse config {}", path.display()))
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
}
