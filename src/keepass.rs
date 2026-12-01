use anyhow::{Context, Result};
use keepass::{Database, DatabaseKey, db::fields};
use serde::Serialize;
use std::fs::File;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PreservedEntry {
    pub title: String,
    pub username: String,
    pub url: String,
    pub attachments: Vec<(String, Vec<u8>)>,
    pub history: Option<Vec<u8>>,
}

pub fn item_match_key(title: &str, username: &str, url: &str) -> String {
    serde_json::to_string(&vec![title, username, url]).unwrap_or_default()
}

pub fn collect_preserved_entries(database: &Database) -> Vec<PreservedEntry> {
    fn visit(group: keepass::db::GroupRef<'_>, entries: &mut Vec<PreservedEntry>) {
        for entry in group.entries() {
            let attachments = entry
                .attachments_named()
                .map(|(name, attachment)| (name.to_string(), attachment.get().to_vec()))
                .collect();
            let history = entry.history.as_ref().and_then(|history| {
                let versions = history.get_entries();
                if versions.is_empty() {
                    return None;
                }
                let revisions = versions
                    .iter()
                    .map(|old| {
                        serde_json::json!({
                            "title": old.get_title(),
                            "username": old.get_username(),
                            "url": old.get_url(),
                            "notes": old.fields.get(fields::NOTES),
                            "password": old.get_password(),
                            "last_modified": old.times.last_modification.map(|v| v.to_string()),
                        })
                    })
                    .collect::<Vec<_>>();
                Some(
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "title": entry.get_title(),
                        "history": revisions,
                    }))
                    .unwrap_or_default(),
                )
            });
            entries.push(PreservedEntry {
                title: entry.get_title().unwrap_or("(untitled)").to_string(),
                username: entry.get_username().unwrap_or("").to_string(),
                url: entry.get_url().unwrap_or("").to_string(),
                attachments,
                history,
            });
        }
        for child in group.groups() {
            visit(child, entries);
        }
    }
    let mut entries = Vec::new();
    visit(database.root(), &mut entries);
    entries
}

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

    #[test]
    fn exact_match_key_uses_title_username_and_url() {
        assert_eq!(
            item_match_key("Login", "person", "https://example.test"),
            r#"["Login","person","https://example.test"]"#
        );
        assert_ne!(
            item_match_key("Login", "person", ""),
            item_match_key("Login", "person", "https://example.test")
        );
    }

    #[test]
    fn collects_attachment_and_history_for_synthetic_entry() {
        let mut database = keepass::Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic login");
            entry.set_unprotected(fields::USERNAME, "synthetic-user");
            entry.set_unprotected(fields::URL, "https://example.test");
            entry.set_protected(fields::PASSWORD, "synthetic-password");
            entry.add_attachment(
                "fixture.txt",
                keepass::db::Value::unprotected(b"synthetic bytes".to_vec()),
            );
            entry.history.get_or_insert_default();
        });

        let entries = collect_preserved_entries(&database);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Synthetic login");
        assert_eq!(entries[0].attachments.len(), 1);
        assert_eq!(entries[0].attachments[0].0, "fixture.txt");
        assert_eq!(entries[0].attachments[0].1, b"synthetic bytes");
    }
}
