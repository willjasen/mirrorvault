use anyhow::{Context, Result};
use keepass::{Database, DatabaseKey, db::fields};
use serde::Serialize;
use std::fs::File;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub count: usize,
    pub with_attachments: usize,
    pub with_history: usize,
    pub with_otp: usize,
    pub with_passkeys: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseSummary {
    pub database: String,
    pub summary: Summary,
}

pub fn open_database(path: &Path, password: &str, key_file: Option<&Path>) -> Result<Database> {
    let mut source =
        File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(key_file) = key_file {
        let mut file = File::open(key_file)
            .with_context(|| format!("could not open key file {}", key_file.display()))?;
        key = key.with_keyfile(&mut file)?;
    }
    Database::open(&mut source, key)
        .with_context(|| format!("could not open KeePass database {}", path.display()))
}

fn walk_entries(
    group: keepass::db::GroupRef<'_>,
    visitor: &mut impl FnMut(keepass::db::EntryRef<'_>),
) {
    for entry in group.entries() {
        visitor(entry);
    }
    for child in group.groups() {
        walk_entries(child, visitor);
    }
}

pub fn count_passkeys(database: &Database) -> usize {
    let mut count = 0;
    walk_entries(database.root(), &mut |entry| {
        if entry
            .fields
            .keys()
            .any(|name| name.starts_with("KPEX_PASSKEY_"))
        {
            count += 1;
        }
    });
    count
}

pub fn summarize_database(
    path: &Path,
    password: &str,
    key_file: Option<&Path>,
) -> Result<DatabaseSummary> {
    let database = open_database(path, password, key_file)?;
    let mut summary = Summary {
        count: 0,
        with_attachments: 0,
        with_history: 0,
        with_otp: 0,
        with_passkeys: 0,
    };
    walk_entries(database.root(), &mut |entry| {
        summary.count += 1;
        if entry.attachments().next().is_some() {
            summary.with_attachments += 1;
        }
        if entry
            .history
            .as_ref()
            .is_some_and(|history| !history.get_entries().is_empty())
        {
            summary.with_history += 1;
        }
        if entry.fields.contains_key(fields::OTP) {
            summary.with_otp += 1;
        }
        if entry
            .fields
            .keys()
            .any(|name| name.starts_with("KPEX_PASSKEY_"))
        {
            summary.with_passkeys += 1;
        }
    });
    Ok(DatabaseSummary {
        database: path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string(),
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::fields;

    #[test]
    fn detects_passkey_fields_without_serializing_values() {
        let mut database = keepass::Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic passkey");
            entry.set_protected(fields::PASSWORD, "synthetic-password");
            entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", "synthetic-id");
        });

        assert_eq!(count_passkeys(&database), 1);
        let db_json = serde_json::to_string(&database).unwrap();
        assert!(db_json.contains("KPEX_PASSKEY_CREDENTIAL_ID"));
    }

    #[test]
    fn ordinary_entry_is_not_a_passkey() {
        let mut database = keepass::Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Ordinary login");
            entry.set_unprotected(fields::USERNAME, "synthetic-user");
        });
        assert_eq!(count_passkeys(&database), 0);
    }
}
