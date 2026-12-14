use crate::security;
use anyhow::{Context, Result, bail};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use keepass::{
    Database, DatabaseKey,
    db::{Value as KeePassValue, fields},
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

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

pub fn collect_preserved_entries(database: &Database) -> Result<Vec<PreservedEntry>> {
    fn visit(group: keepass::db::GroupRef<'_>, entries: &mut Vec<PreservedEntry>) -> Result<()> {
        for entry in group.entries() {
            let attachments = entry
                .attachments_named()
                .map(|(name, attachment)| (name.to_string(), attachment.get().to_vec()))
                .collect();
            let history = if let Some(history) = entry.history.as_ref() {
                let versions = history.get_entries();
                if versions.is_empty() {
                    None
                } else {
                    let revisions = versions
                        .iter()
                        .enumerate()
                        .map(|(index, revision)| {
                            let mut value = serde_json::to_value(revision)
                                .context("could not serialize a KeePass history revision")?;
                            let historical = entry
                                .historical(index)
                                .context("KeePass history revision was unavailable")?;
                            let attachments = historical
                                .attachments_named()
                                .map(|(name, attachment)| {
                                    serde_json::json!({
                                        "file_name": name,
                                        "content_base64": STANDARD.encode(attachment.get()),
                                    })
                                })
                                .collect::<Vec<_>>();
                            value
                                .as_object_mut()
                                .context("serialized KeePass history revision was not an object")?
                                .insert(
                                    "attachment_payloads".to_string(),
                                    serde_json::json!(attachments),
                                );
                            Ok(value)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Some(
                        serde_json::to_vec_pretty(&serde_json::json!({
                            "schema_version": 1,
                            "title": entry.get_title(),
                            "history": revisions,
                        }))
                        .context("could not serialize KeePass entry history")?,
                    )
                }
            } else {
                None
            };
            entries.push(PreservedEntry {
                title: entry.get_title().unwrap_or("(untitled)").to_string(),
                username: entry.get_username().unwrap_or("").to_string(),
                url: entry.get_url().unwrap_or("").to_string(),
                attachments,
                history,
            });
        }
        for child in group.groups() {
            visit(child, entries)?;
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(database.root(), &mut entries)?;
    Ok(entries)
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

#[derive(Debug, Clone, Serialize)]
pub struct VaultwardenSummary {
    pub folders: usize,
    pub collections: usize,
    pub items: usize,
    pub with_passkeys: usize,
    pub items_with_attachments: usize,
    pub attachments: usize,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupResult {
    pub database: String,
    pub folders: usize,
    pub collections: usize,
    pub items: usize,
    pub counts: BTreeMap<String, usize>,
}

pub fn open_database(path: &Path, password: &str, key_file: Option<&Path>) -> Result<Database> {
    security::validate_untrusted_path(path)?;
    let mut source =
        File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(key_file) = key_file {
        security::validate_untrusted_path(key_file)?;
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

pub fn bitwarden_keepass_xml(database: &Database) -> Result<String> {
    fn xml_text(value: &str) -> Result<String> {
        let mut escaped = String::with_capacity(value.len());
        for character in value.chars() {
            match character {
                '\t'
                | '\n'
                | '\r'
                | '\u{20}'..='\u{D7FF}'
                | '\u{E000}'..='\u{FFFD}'
                | '\u{10000}'..='\u{10FFFF}' => match character {
                    '&' => escaped.push_str("&amp;"),
                    '<' => escaped.push_str("&lt;"),
                    '>' => escaped.push_str("&gt;"),
                    '"' => escaped.push_str("&quot;"),
                    '\'' => escaped.push_str("&apos;"),
                    _ => escaped.push(character),
                },
                _ => bail!("KeePass data contains a character that cannot be represented in XML."),
            }
        }
        Ok(escaped)
    }

    fn append_entry(entry: keepass::db::EntryRef<'_>, output: &mut String) -> Result<()> {
        if !entry.tags.is_empty()
            || !entry.custom_data.is_empty()
            || entry.autotype.is_some()
            || entry.override_url.is_some()
            || entry.foreground_color.is_some()
            || entry.background_color.is_some()
            || entry.icon().is_some()
            || entry.times.expires == Some(true)
        {
            bail!(
                "KeePass entry metadata beyond string fields is not supported by the Bitwarden KeePass XML importer."
            );
        }

        output.push_str("<Entry>");
        let mut fields = entry.fields.iter().collect::<Vec<_>>();
        fields.sort_unstable_by(|left, right| left.0.cmp(right.0));
        for (name, field_value) in fields {
            let value = field_value.get();
            if name.trim().is_empty() {
                bail!("The Bitwarden KeePass XML importer cannot preserve empty field names.");
            }
            if value.is_empty() {
                continue;
            }
            if value.trim().is_empty() {
                bail!(
                    "The Bitwarden KeePass XML importer cannot preserve whitespace-only field values."
                );
            }
            output.push_str("<String><Key>");
            output.push_str(&xml_text(name)?);
            output.push_str("</Key><Value");
            if field_value.is_protected() {
                output.push_str(" ProtectInMemory=\"True\"");
            }
            output.push('>');
            output.push_str(&xml_text(value)?);
            output.push_str("</Value></String>");
        }
        output.push_str("</Entry>");
        Ok(())
    }

    fn append_group(group: keepass::db::GroupRef<'_>, output: &mut String) -> Result<()> {
        if group
            .notes
            .as_deref()
            .is_some_and(|notes| !notes.is_empty())
            || !group.tags.is_empty()
            || !group.custom_data.is_empty()
            || group.icon().is_some()
            || group.default_autotype_sequence.is_some()
            || group.enable_autotype.is_some()
            || group.enable_searching.is_some()
            || group.times.expires == Some(true)
        {
            bail!(
                "KeePass group metadata beyond its name is not supported by the Bitwarden KeePass XML importer."
            );
        }

        output.push_str("<Group><Name>");
        output.push_str(&xml_text(&group.name)?);
        output.push_str("</Name>");
        for entry in group.entries() {
            append_entry(entry, output)?;
        }
        for child in group.groups() {
            append_group(child, output)?;
        }
        output.push_str("</Group>");
        Ok(())
    }

    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta/><Root>");
    append_group(database.root(), &mut xml)?;
    xml.push_str("</Root></KeePassFile>");
    Ok(xml)
}

pub fn count_entries(database: &Database) -> usize {
    let mut count = 0;
    walk_entries(database.root(), &mut |_| count += 1);
    count
}

fn passkey_field(entry: &keepass::db::Entry, name: &str) -> Option<String> {
    entry.fields.get(name).map(|value| value.get().to_string())
}

fn decode_base64url(value: &str, description: &str) -> Result<Vec<u8>> {
    if value.is_empty() {
        bail!("Unsupported passkey: {description} is empty.");
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .with_context(|| format!("Unsupported passkey: {description} is not valid base64url."))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(digits, 16).ok()
        })
        .collect()
}

fn credential_id_from_vaultwarden(value: &str) -> Result<Vec<u8>> {
    if let Some(encoded) = value.strip_prefix("b64.") {
        return decode_base64url(encoded, "credential ID");
    }
    if value.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| value.as_bytes().get(index) == Some(&b'-'))
    {
        let hex = value.replace('-', "");
        return decode_hex(&hex)
            .context("Unsupported Vaultwarden passkey: credential ID UUID is malformed.");
    }
    if value.len() % 2 == 0
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Some(bytes) = decode_hex(value)
    {
        return Ok(bytes);
    }
    decode_base64url(value, "credential ID")
}

fn credential_id_to_keepass(value: &str) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(credential_id_from_vaultwarden(value)?))
}

fn credential_id_to_vaultwarden(value: &str) -> Result<String> {
    let bytes = decode_base64url(value, "KeePassXC credential ID")?;
    if bytes.len() == 16 {
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        return Ok(format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        ));
    }
    Ok(format!("b64.{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn is_p256_private_key_pem(pem: &str) -> Result<Vec<u8>> {
    let pem = pem.trim();
    if !pem.starts_with("-----BEGIN PRIVATE KEY-----")
        || !pem.ends_with("-----END PRIVATE KEY-----")
    {
        bail!("Unsupported KeePassXC passkey private-key format.");
    }
    let der_text = pem
        .strip_prefix("-----BEGIN PRIVATE KEY-----")
        .and_then(|text| text.strip_suffix("-----END PRIVATE KEY-----"))
        .unwrap_or("")
        .replace(['\r', '\n', ' ', '\t'], "");
    let der = STANDARD
        .decode(der_text)
        .context("Unsupported KeePassXC passkey: private-key PEM is malformed.")?;
    const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    if !der.windows(P256_OID.len()).any(|window| window == P256_OID) {
        bail!("Unsupported KeePassXC passkey algorithm; only P-256 ECDSA is supported.");
    }
    Ok(der)
}

fn private_key_pem_to_key_value(pem: &str) -> Result<String> {
    let der = is_p256_private_key_pem(pem)?;
    Ok(URL_SAFE_NO_PAD.encode(der))
}

fn key_value_to_private_key_pem(key_value: &str) -> Result<String> {
    let der = URL_SAFE_NO_PAD
        .decode(key_value)
        .or_else(|_| URL_SAFE.decode(key_value))
        .or_else(|_| STANDARD.decode(key_value))
        .context("Unsupported Vaultwarden passkey: keyValue is not valid base64 DER.")?;
    const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    if !der.windows(P256_OID.len()).any(|window| window == P256_OID) {
        bail!("Unsupported Vaultwarden passkey algorithm; only P-256 ECDSA is supported.");
    }
    let encoded = STANDARD.encode(der);
    let mut lines = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        lines.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        lines.push('\n');
    }
    lines.push_str("-----END PRIVATE KEY-----\n");
    Ok(lines)
}

pub fn build_vaultwarden_passkey_import(database: &Database) -> Result<Vec<u8>> {
    let mut items = Vec::new();
    let mut passkey_build_error: Option<anyhow::Error> = None;
    walk_entries(database.root(), &mut |entry| {
        let has_passkey = entry
            .fields
            .keys()
            .any(|name| name.starts_with("KPEX_PASSKEY_"));
        if !has_passkey {
            return;
        }
        let credential_id = passkey_field(&*entry, "KPEX_PASSKEY_CREDENTIAL_ID");
        let private_key = passkey_field(&*entry, "KPEX_PASSKEY_PRIVATE_KEY_PEM");
        let relying_party = passkey_field(&*entry, "KPEX_PASSKEY_RELYING_PARTY");
        let username = passkey_field(&*entry, "KPEX_PASSKEY_USERNAME")
            .or_else(|| entry.get_username().map(str::to_string));
        let user_handle = passkey_field(&*entry, "KPEX_PASSKEY_USER_HANDLE");
        let url = entry.get_url().unwrap_or("").to_string();
        let title = entry.get_title().unwrap_or("(untitled)").to_string();
        if let (Some(credential_id), Some(private_key), Some(relying_party), Some(username)) =
            (credential_id, private_key, relying_party, username)
        {
            let result = credential_id_to_vaultwarden(&credential_id).and_then(|credential_id| {
                private_key_pem_to_key_value(&private_key)
                    .map(|key_value| (credential_id, key_value))
            });
            match result {
                Ok((credential_id, key_value)) => items.push(serde_json::json!({
                    "name": title,
                    "type": 1,
                    "reprompt": 0,
                    "notes": null,
                    "favorite": false,
                    "login": {
                        "uris": [{"match": null, "uri": url}],
                        "username": username,
                        "password": null,
                        "totp": null,
                        "fido2Credentials": [{
                            "credentialId": credential_id,
                            "keyType": "public-key",
                            "keyAlgorithm": "ECDSA",
                            "keyCurve": "P-256",
                            "keyValue": key_value,
                            "rpId": relying_party,
                            "userHandle": user_handle,
                            "userName": username,
                            "counter": "0",
                            "rpName": relying_party,
                            "userDisplayName": username,
                            "discoverable": "true",
                            "creationDate": chrono::Utc::now().to_rfc3339()
                        }]
                    },
                    "folderId": null,
                    "organizationId": null,
                    "collectionIds": null
                })),
                Err(error) => passkey_build_error = Some(error),
            }
        } else {
            passkey_build_error = Some(anyhow::anyhow!(
                "Unsupported incomplete KeePassXC passkey; credential ID, private key, relying-party ID, and username are required."
            ));
        }
    });
    if let Some(error) = passkey_build_error {
        return Err(error);
    }
    if items.is_empty() {
        bail!("No supported KeePassXC passkeys were found.");
    }
    Ok(serde_json::to_vec(&serde_json::json!({
        "encrypted": false,
        "folders": [],
        "items": items
    }))?)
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

pub fn slugify(value: &str) -> String {
    let mut slug = String::new();
    for ch in value.trim().to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "database".to_string()
    } else {
        slug.to_string()
    }
}

pub fn timestamp_path(path: &Path, timestamp: &str) -> PathBuf {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let suffix = path
        .extension()
        .map(|value| format!(".{}", value.to_string_lossy()))
        .unwrap_or_default();
    path.with_file_name(format!("{stem}-{timestamp}{suffix}"))
}

pub fn validate_vaultwarden_export(vault_export: &Value) -> Result<()> {
    if !vault_export.is_object() {
        bail!("Malformed Vaultwarden export: top-level JSON must be an object.");
    }

    let items = vault_export
        .get("items")
        .ok_or_else(|| anyhow::anyhow!("Malformed Vaultwarden export: missing `items` array."))?;
    if !items.is_array() {
        bail!("Malformed Vaultwarden export: `items` must be an array.");
    }

    for field in ["folders", "collections"] {
        if let Some(value) = vault_export.get(field)
            && !value.is_array()
        {
            bail!("Malformed Vaultwarden export: `{field}` must be an array when present.");
        }
    }

    Ok(())
}

pub fn summarize_vaultwarden_export(vault_export: &Value) -> VaultwardenSummary {
    let items = vault_export
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .expect("Vaultwarden export items were validated");
    let folders = vault_export
        .get("folders")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let collections = vault_export
        .get("collections")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mut counts = BTreeMap::new();
    let mut items_with_attachments = 0;
    let mut attachments = 0;
    let mut with_passkeys = 0;
    for item in &items {
        let type_name = match item.get("type").and_then(Value::as_i64) {
            Some(1) => "logins",
            Some(2) => "secure_notes",
            Some(3) => "cards",
            Some(4) => "identities",
            _ => "other",
        };
        *counts.entry(type_name.to_string()).or_insert(0) += 1;
        if let Some(list) = item.get("attachments").and_then(Value::as_array)
            && !list.is_empty()
        {
            items_with_attachments += 1;
            attachments += list.len();
        }
        if item
            .pointer("/login/fido2Credentials")
            .and_then(Value::as_array)
            .is_some_and(|list| !list.is_empty())
        {
            with_passkeys += 1;
        }
    }
    VaultwardenSummary {
        folders,
        collections,
        items: items.len(),
        with_passkeys,
        items_with_attachments,
        attachments,
        counts,
    }
}

fn item_notes(item: &Value) -> String {
    let notes = item.get("notes").and_then(Value::as_str).unwrap_or("");
    let mut extras = Vec::new();
    if let Some(id) = item.get("id").and_then(Value::as_str) {
        extras.push(format!("Bitwarden item ID: {id}"));
    }
    if let Some(id) = item.get("organizationId").and_then(Value::as_str) {
        extras.push(format!("Bitwarden organization ID: {id}"));
    }
    if let Some(ids) = item.get("collectionIds").and_then(Value::as_array) {
        let ids: Vec<_> = ids.iter().filter_map(Value::as_str).collect();
        if !ids.is_empty() {
            extras.push(format!("Bitwarden collection IDs: {}", ids.join(", ")));
        }
    }
    if let Some(fields) = item.get("fields").and_then(Value::as_array) {
        let custom: Vec<_> = fields
            .iter()
            .filter_map(|field| {
                let name = field.get("name").and_then(Value::as_str)?;
                let value = field.get("value").and_then(Value::as_str).unwrap_or("");
                Some(format!("- {name}: {value}"))
            })
            .collect();
        if !custom.is_empty() {
            extras.push(format!("Custom fields:\n{}", custom.join("\n")));
        }
    }
    if extras.is_empty() {
        notes.to_string()
    } else {
        let metadata = format!("Vaultwarden metadata:\n{}", extras.join("\n"));
        if notes.is_empty() {
            metadata
        } else {
            format!("{notes}\n\n{metadata}")
        }
    }
}

fn item_group_path(
    item: &Value,
    folders: &BTreeMap<String, String>,
    collections: &BTreeMap<String, String>,
) -> String {
    if let Some(folder_id) = item.get("folderId").and_then(Value::as_str)
        && let Some(path) = folders.get(folder_id)
    {
        return path.clone();
    }
    if let Some(ids) = item.get("collectionIds").and_then(Value::as_array) {
        for id in ids.iter().filter_map(Value::as_str) {
            if let Some(path) = collections.get(id) {
                return path.clone();
            }
        }
    }
    if item.get("organizationId").and_then(Value::as_str).is_some() {
        "Organizations".to_string()
    } else {
        String::new()
    }
}

fn ensure_group(database: &mut Database, path: &str) -> keepass::db::GroupId {
    let normalized = path.trim_matches('/');
    if normalized.is_empty() {
        return database.root().id();
    }
    let mut parent_id = database.root().id();
    for name in normalized.split('/') {
        let existing = database.group(parent_id).and_then(|group| {
            group
                .groups()
                .find(|child| child.name.eq_ignore_ascii_case(name))
                .map(|child| child.id())
        });
        parent_id = if let Some(id) = existing {
            id
        } else {
            let mut parent = database
                .group_mut(parent_id)
                .expect("KeePass parent group exists");
            let mut group = parent.add_group();
            group.name = name.to_string();
            group.as_ref().id()
        };
    }
    parent_id
}

pub fn backup_vaultwarden_to_keepass(
    vault_export: &Value,
    db_path: &Path,
    password: &str,
    key_file: Option<&Path>,
    overwrite: bool,
) -> Result<BackupResult> {
    backup_vaultwarden_to_keepass_with_attachments(
        vault_export,
        db_path,
        password,
        key_file,
        overwrite,
        &BTreeMap::new(),
    )
}

pub fn backup_vaultwarden_to_keepass_with_attachments(
    vault_export: &Value,
    db_path: &Path,
    password: &str,
    key_file: Option<&Path>,
    overwrite: bool,
    attachments: &BTreeMap<String, (String, Vec<u8>)>,
) -> Result<BackupResult> {
    validate_vaultwarden_export(vault_export)?;
    let db_path = security::prepare_write_path(&db_path)?;
    if db_path.exists() && !overwrite {
        bail!(
            "{} already exists. Pass --overwrite-backup to replace it.",
            db_path.display()
        );
    }
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if db_path.exists() {
        fs::remove_file(&db_path)?;
    }

    let mut database = Database::new();
    let mut folders = BTreeMap::new();
    if let Some(list) = vault_export.get("folders").and_then(Value::as_array) {
        for folder in list {
            if let (Some(id), Some(name)) = (
                folder.get("id").and_then(Value::as_str),
                folder.get("name").and_then(Value::as_str),
            ) {
                folders.insert(id.to_string(), name.to_string());
            }
        }
    }
    let mut collections = BTreeMap::new();
    if let Some(list) = vault_export.get("collections").and_then(Value::as_array) {
        for collection in list {
            if let (Some(id), Some(name)) = (
                collection.get("id").and_then(Value::as_str),
                collection.get("name").and_then(Value::as_str),
            ) {
                collections.insert(id.to_string(), name.to_string());
            }
        }
    }

    let mut counts = BTreeMap::new();
    for name in [
        "logins",
        "passkeys",
        "secure_notes",
        "cards",
        "identities",
        "attachments",
        "skipped",
    ] {
        counts.insert(name.to_string(), 0);
    }
    let items = vault_export
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for item in &items {
        let group_id = ensure_group(
            &mut database,
            &item_group_path(item, &folders, &collections),
        );
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("(untitled)");
        let item_type = item.get("type").and_then(Value::as_i64).unwrap_or(0);
        let mut entry_added = false;
        let mut group = database.group_mut(group_id).expect("KeePass group exists");
        let mut entry = group.add_entry();
        match item_type {
            1 => {
                let login = item.get("login").cloned().unwrap_or(Value::Null);
                let username = login.get("username").and_then(Value::as_str).unwrap_or("");
                let password = login.get("password").and_then(Value::as_str).unwrap_or("");
                let url = login
                    .get("uris")
                    .and_then(Value::as_array)
                    .and_then(|uris| {
                        uris.iter()
                            .find_map(|uri| uri.get("uri").and_then(Value::as_str))
                    })
                    .unwrap_or("");
                entry.edit(|entry| {
                    entry.set_unprotected(fields::TITLE, name);
                    entry.set_protected(fields::USERNAME, username);
                    entry.set_protected(fields::PASSWORD, password);
                    entry.set_unprotected(fields::URL, url);
                    entry.set_unprotected(fields::NOTES, item_notes(item));
                });
                if let Some(totp) = login.get("totp").and_then(Value::as_str) {
                    entry.edit(|entry| entry.set_unprotected("Bitwarden TOTP", totp));
                }
                if let Some(credentials) = login.get("fido2Credentials").and_then(Value::as_array) {
                    for credential in credentials {
                        let credential_id = credential
                            .get("credentialId")
                            .and_then(Value::as_str)
                            .context("Unsupported Vaultwarden passkey: credentialId is missing.")?;
                        let key_type = credential
                            .get("keyType")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let key_algorithm = credential
                            .get("keyAlgorithm")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let key_curve = credential
                            .get("keyCurve")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let key_value = credential
                            .get("keyValue")
                            .and_then(Value::as_str)
                            .context("Unsupported Vaultwarden passkey: keyValue is missing.")?;
                        let rp_id = credential
                            .get("rpId")
                            .and_then(Value::as_str)
                            .context("Unsupported Vaultwarden passkey: rpId is missing.")?;
                        let user_handle = credential.get("userHandle").and_then(Value::as_str);
                        let user_name = credential
                            .get("userName")
                            .and_then(Value::as_str)
                            .or_else(|| Some(username));
                        let rp_name = credential.get("rpName").and_then(Value::as_str);
                        let user_display_name =
                            credential.get("userDisplayName").and_then(Value::as_str);
                        let counter = credential
                            .get("counter")
                            .and_then(Value::as_str)
                            .unwrap_or("0");
                        let discoverable = credential
                            .get("discoverable")
                            .and_then(Value::as_str)
                            .unwrap_or("false");
                        let creation_date = credential
                            .get("creationDate")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if key_type != "public-key"
                            || key_algorithm != "ECDSA"
                            || key_curve != "P-256"
                        {
                            bail!(
                                "Unsupported Vaultwarden passkey algorithm; only public-key ECDSA P-256 is supported."
                            );
                        }
                        let credential_id = credential_id_to_keepass(credential_id)?;
                        let private_key = key_value_to_private_key_pem(key_value)?;
                        entry.edit(|entry| {
                            entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", &credential_id);
                            entry.set_unprotected("KPEX_PASSKEY_RELYING_PARTY", rp_id);
                            if let Some(user_name) = user_name {
                                entry.set_unprotected("KPEX_PASSKEY_USERNAME", user_name);
                            }
                            if let Some(user_handle) = user_handle {
                                entry.set_protected("KPEX_PASSKEY_USER_HANDLE", user_handle);
                            }
                            entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", private_key);
                            entry.set_unprotected("KPEX_PASSKEY_KEY_TYPE", key_type);
                            entry.set_unprotected("KPEX_PASSKEY_KEY_ALGORITHM", key_algorithm);
                            entry.set_unprotected("KPEX_PASSKEY_KEY_CURVE", key_curve);
                            entry.set_unprotected("KPEX_PASSKEY_COUNTER", counter);
                            entry.set_unprotected("KPEX_PASSKEY_DISCOVERABLE", discoverable);
                            if !creation_date.is_empty() {
                                entry.set_unprotected("KPEX_PASSKEY_CREATION_DATE", creation_date);
                            }
                            if let Some(rp_name) = rp_name {
                                entry.set_unprotected("KPEX_PASSKEY_RP_NAME", rp_name);
                            }
                            if let Some(user_display_name) = user_display_name {
                                entry.set_unprotected(
                                    "KPEX_PASSKEY_USER_DISPLAY_NAME",
                                    user_display_name,
                                );
                            }
                            entry.set_unprotected("KPEX_PASSKEY_FLAG_BE", "1");
                            entry.set_unprotected("KPEX_PASSKEY_FLAG_BS", "1");
                        });
                        *counts.get_mut("passkeys").unwrap() += 1;
                    }
                }
                *counts.get_mut("logins").unwrap() += 1;
                entry_added = true;
            }
            2 => {
                entry.edit(|entry| {
                    entry.set_unprotected(fields::TITLE, name);
                    entry.set_unprotected(fields::NOTES, item_notes(item));
                });
                *counts.get_mut("secure_notes").unwrap() += 1;
                entry_added = true;
            }
            3 => {
                let card = item.get("card").cloned().unwrap_or(Value::Null);
                let holder = card
                    .get("cardholderName")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let number = card.get("number").and_then(Value::as_str).unwrap_or("");
                let exp_month = card.get("expMonth").and_then(Value::as_str).unwrap_or("");
                let exp_year = card.get("expYear").and_then(Value::as_str).unwrap_or("");
                let brand = card.get("brand").and_then(Value::as_str).unwrap_or("");
                let code = card.get("code").and_then(Value::as_str).unwrap_or("");
                let notes = format!(
                    "{}\nCardholder: {}\nBrand: {}\nNumber: {}\nExpiration: {}/{}\nCode: {}",
                    item_notes(item),
                    holder,
                    brand,
                    number,
                    exp_month,
                    exp_year,
                    code
                );
                entry.edit(|entry| {
                    entry.set_unprotected(fields::TITLE, name);
                    entry.set_protected(fields::USERNAME, holder);
                    entry.set_protected(fields::PASSWORD, number);
                    entry.set_unprotected(fields::NOTES, notes);
                });
                *counts.get_mut("cards").unwrap() += 1;
                entry_added = true;
            }
            4 => {
                let identity = item.get("identity").cloned().unwrap_or(Value::Null);
                let username = identity
                    .get("username")
                    .and_then(Value::as_str)
                    .or_else(|| identity.get("email").and_then(Value::as_str))
                    .unwrap_or("");
                let mut identity_lines = Vec::new();
                if let Some(object) = identity.as_object() {
                    for (key, value) in object {
                        if let Some(text) = value.as_str().filter(|text| !text.is_empty()) {
                            identity_lines.push(format!("{key}: {text}"));
                        }
                    }
                }
                let notes = if identity_lines.is_empty() {
                    item_notes(item)
                } else {
                    format!("{}\n{}", item_notes(item), identity_lines.join("\n"))
                };
                entry.edit(|entry| {
                    entry.set_unprotected(fields::TITLE, name);
                    entry.set_unprotected(fields::USERNAME, username);
                    entry.set_unprotected(fields::NOTES, notes);
                });
                *counts.get_mut("identities").unwrap() += 1;
                entry_added = true;
            }
            _ => *counts.get_mut("skipped").unwrap() += 1,
        }
        if entry_added && let Some(list) = item.get("attachments").and_then(Value::as_array) {
            for attachment in list {
                let id = attachment
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .context(
                        "Attachment metadata is missing: attachment identifier is unavailable.",
                    )?;
                let filename = attachment
                    .get("fileName")
                    .and_then(Value::as_str)
                    .or_else(|| attachment.get("name").and_then(Value::as_str))
                    .filter(|name| !name.is_empty())
                    .context(
                        "Attachment metadata is missing: attachment filename is unavailable.",
                    )?;
                if let Some((name, data)) = attachments.get(id) {
                    entry.add_attachment(
                        if name.is_empty() { filename } else { name },
                        KeePassValue::protected(data.clone()),
                    );
                    *counts.get_mut("attachments").unwrap() += 1;
                }
            }
        }
    }

    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(key_file) = key_file {
        security::validate_untrusted_path(key_file)?;
        let mut file = File::open(key_file)
            .with_context(|| format!("could not open key file {}", key_file.display()))?;
        key = key.with_keyfile(&mut file)?;
    }
    let mut file = File::create(&db_path)
        .with_context(|| format!("could not create {}", db_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("could not restrict {}", db_path.display()))?;
    }
    database
        .save(&mut file, key)
        .map_err(|error| anyhow::anyhow!("could not save KDBX: {error}"))?;
    file.flush()?;

    Ok(BackupResult {
        database: db_path.to_string_lossy().to_string(),
        folders: folders.len(),
        collections: collections.len(),
        items: items.len(),
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::fields;

    #[test]
    fn credential_ids_round_trip_between_keepass_and_vaultwarden_formats() {
        let uuid_bytes = [
            0xa3, 0xe1, 0x5f, 0x8b, 0x27, 0xc1, 0x42, 0xae, 0x90, 0xcf, 0xa6, 0x15, 0xad, 0x87,
            0x85, 0x4f,
        ];
        let keepass_id = URL_SAFE_NO_PAD.encode(uuid_bytes);
        let vaultwarden_id = "a3e15f8b-27c1-42ae-90cf-a615ad87854f";

        assert_eq!(
            credential_id_to_vaultwarden(&keepass_id).unwrap(),
            vaultwarden_id
        );
        assert_eq!(
            credential_id_to_keepass(vaultwarden_id).unwrap(),
            keepass_id
        );
        assert_eq!(
            credential_id_to_keepass(&format!("b64.{keepass_id}")).unwrap(),
            keepass_id
        );
        assert_eq!(
            credential_id_to_keepass("a3e15f8b27c142ae90cfa615ad87854f").unwrap(),
            keepass_id
        );

        let arbitrary_id = URL_SAFE_NO_PAD.encode([0x01, 0x02, 0x03, 0x04]);
        let vaultwarden_arbitrary_id = format!("b64.{arbitrary_id}");
        assert_eq!(
            credential_id_to_vaultwarden(&arbitrary_id).unwrap(),
            vaultwarden_arbitrary_id
        );
        assert_eq!(
            credential_id_to_keepass(&vaultwarden_arbitrary_id).unwrap(),
            arbitrary_id
        );
        assert!(credential_id_to_keepass("b64.").is_err());
        assert!(credential_id_to_vaultwarden("").is_err());
        assert!(credential_id_to_keepass("not a credential id").is_err());
    }

    #[test]
    fn passkey_import_and_backup_use_the_canonical_credential_id() {
        const PRIVATE_KEY_VALUE: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgmr4GQQjerojFuf0ZouOuUllMvAwxZSZAfB6gwDYcLiehRANCAAT0WR5zVSp6ieusvjkLkzaGc7fjGBmwpiuLPxR_d-ZjqMI9L2DKh-takp6wGt2x0n4jzr1KA352NZg0vjZX9CHh";
        let uuid_bytes = [
            0xa3, 0xe1, 0x5f, 0x8b, 0x27, 0xc1, 0x42, 0xae, 0x90, 0xcf, 0xa6, 0x15, 0xad, 0x87,
            0x85, 0x4f,
        ];
        let keepass_id = URL_SAFE_NO_PAD.encode(uuid_bytes);
        let der = URL_SAFE_NO_PAD.decode(PRIVATE_KEY_VALUE).unwrap();
        let pem_body = STANDARD.encode(der);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----\n");

        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic passkey");
            entry.set_unprotected(fields::USERNAME, "synthetic-user");
            entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", &keepass_id);
            entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", &pem);
            entry.set_unprotected("KPEX_PASSKEY_RELYING_PARTY", "example.test");
            entry.set_unprotected("KPEX_PASSKEY_USERNAME", "synthetic-user");
        });

        let imported: Value =
            serde_json::from_slice(&build_vaultwarden_passkey_import(&database).unwrap()).unwrap();
        assert_eq!(
            imported["items"][0]["login"]["fido2Credentials"][0]["credentialId"],
            "a3e15f8b-27c1-42ae-90cf-a615ad87854f"
        );

        let temp_dir = tempfile::tempdir().unwrap();
        let backup_path = temp_dir.path().join("backup.kdbx");
        backup_vaultwarden_to_keepass(&imported, &backup_path, "synthetic-password", None, false)
            .unwrap();
        let restored = open_database(&backup_path, "synthetic-password", None).unwrap();
        let root = restored.root();
        let entry = root
            .entries()
            .find(|entry| entry.get_title() == Some("Synthetic passkey"))
            .unwrap();
        assert_eq!(
            entry
                .fields
                .get("KPEX_PASSKEY_CREDENTIAL_ID")
                .map(|value| value.get().to_string())
                .as_deref(),
            Some(keepass_id.as_str())
        );
    }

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
        let mut root = database.root_mut();
        let mut group = root.add_group();
        group.name = "Nested".to_string();
        let mut entry = group.add_entry();
        entry.edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic login");
            entry.set_unprotected(fields::USERNAME, "synthetic-user");
            entry.set_unprotected(fields::URL, "https://example.test");
            entry.set_protected(fields::PASSWORD, "previous-password");
            entry.set_protected("Recovery answer", "previous-custom-value");
            entry.add_attachment(
                "fixture.txt",
                keepass::db::Value::unprotected(b"synthetic bytes".to_vec()),
            );
        });
        entry.edit_tracking(|entry| {
            entry.set_protected(fields::PASSWORD, "current-password");
        });

        let entries = collect_preserved_entries(&database).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Synthetic login");
        assert_eq!(entries[0].attachments.len(), 1);
        assert_eq!(entries[0].attachments[0].0, "fixture.txt");
        assert_eq!(entries[0].attachments[0].1, b"synthetic bytes");
        let history: Value = serde_json::from_slice(entries[0].history.as_ref().unwrap()).unwrap();
        let history_entry = history["history"][0].to_string();
        assert_eq!(history["title"], "Synthetic login");
        assert!(history_entry.contains("previous-password"));
        assert!(history_entry.contains("Recovery answer"));
        assert!(history_entry.contains("previous-custom-value"));
        assert!(history_entry.contains("fixture.txt"));
        assert!(history_entry.contains(&STANDARD.encode(b"synthetic bytes")));
    }

    #[test]
    fn bitwarden_xml_preserves_nested_groups_unicode_and_entry_fields() {
        let mut database = keepass::Database::new();
        let mut root = database.root_mut();
        let mut group = root.add_group();
        group.name = "Travel & Tools".to_string();
        let mut nested = group.add_group();
        nested.name = "日本語".to_string();
        let mut entry = nested.add_entry();
        entry.edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Café <login>");
            entry.set_unprotected(fields::USERNAME, "person@example.test");
            entry.set_protected(fields::PASSWORD, "synthetic & secret");
            entry.set_unprotected(fields::URL, "https://example.test/?first=1&second=2");
            entry.set_unprotected(fields::NOTES, "first line\nsecond line");
            entry.set_protected("Recovery & details", "秘密 <answer> & more");
        });

        let xml = bitwarden_keepass_xml(&database).unwrap();
        assert!(xml.contains("<Name>Travel &amp; Tools</Name>"));
        assert!(xml.contains("<Name>日本語</Name>"));
        assert!(xml.contains("<Key>Title</Key><Value>Café &lt;login&gt;</Value>"));
        assert!(xml.contains(
            "<Key>Password</Key><Value ProtectInMemory=\"True\">synthetic &amp; secret</Value>"
        ));
        assert!(xml.contains(
            "<Key>Recovery &amp; details</Key><Value ProtectInMemory=\"True\">秘密 &lt;answer&gt; &amp; more</Value>"
        ));
        assert!(xml.contains("<Key>Notes</Key><Value>first line\nsecond line</Value>"));
        assert!(xml.contains("https://example.test/?first=1&amp;second=2"));
    }

    #[test]
    fn bitwarden_xml_excludes_history_and_attachments_for_the_separate_preservation_pass() {
        let mut database = keepass::Database::new();
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic login");
            entry.set_protected(fields::PASSWORD, "synthetic-history-password");
            entry.add_attachment(
                "synthetic-attachment-name",
                KeePassValue::unprotected(b"synthetic attachment content".to_vec()),
            );
        });
        entry.edit_tracking(|entry| {
            entry.set_protected(fields::PASSWORD, "synthetic-current-password");
        });

        let xml = bitwarden_keepass_xml(&database).unwrap();
        assert!(xml.contains("synthetic-current-password"));
        assert!(!xml.contains("synthetic-history-password"));
        assert!(!xml.contains("synthetic-attachment-name"));
        assert!(!xml.contains("synthetic attachment content"));
    }

    #[test]
    fn bitwarden_xml_rejects_unsupported_metadata_without_disclosing_values() {
        let mut database = keepass::Database::new();
        let mut root = database.root_mut();
        let mut group = root.add_group();
        group.name = "Synthetic group".to_string();
        group.notes = Some("synthetic unsupported group notes".to_string());

        let error = bitwarden_keepass_xml(&database).unwrap_err();
        assert!(error.to_string().contains("group metadata beyond its name"));
        assert!(
            !error
                .to_string()
                .contains("synthetic unsupported group notes")
        );
    }

    #[test]
    fn bitwarden_xml_rejects_xml_control_characters_and_whitespace_only_fields() {
        let mut database = keepass::Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic\u{1}title");
        });
        assert!(
            bitwarden_keepass_xml(&database)
                .unwrap_err()
                .to_string()
                .contains("cannot be represented in XML")
        );

        let mut database = keepass::Database::new();
        database
            .root_mut()
            .add_entry()
            .set_unprotected("Custom", " \n\t ");
        assert!(
            bitwarden_keepass_xml(&database)
                .unwrap_err()
                .to_string()
                .contains("whitespace-only")
        );

        let mut database = keepass::Database::new();
        database.root_mut().add_entry().set_unprotected("", "value");
        assert!(
            bitwarden_keepass_xml(&database)
                .unwrap_err()
                .to_string()
                .contains("empty field names")
        );
    }

    #[test]
    fn slug_and_timestamp_match_backup_naming() {
        assert_eq!(slugify("Will Example <Team>"), "will-example-team");
        let path = timestamp_path(Path::new("/tmp/test.kdbx"), "20990101-010101");
        assert_eq!(path, PathBuf::from("/tmp/test-20990101-010101.kdbx"));
    }

    #[test]
    fn reverse_backup_rejects_malformed_export_items() {
        let malformed = [
            serde_json::json!({ "folders": [] }),
            serde_json::json!({ "items": null }),
            serde_json::json!({ "items": {"id": "not-an-array"} }),
        ];

        for export in malformed {
            let error = validate_vaultwarden_export(&export).unwrap_err();
            assert!(error.to_string().contains("Malformed Vaultwarden export"));
        }

        assert!(
            validate_vaultwarden_export(&serde_json::json!({
                "folders": [],
                "collections": [],
                "items": []
            }))
            .is_ok()
        );
    }

    #[test]
    fn reverse_backup_maps_groups_and_preserves_source_database() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.kdbx");
        let source_password = "source-password";
        let mut source_database = Database::new();
        source_database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Keepass-only sentinel");
        });
        let key = DatabaseKey::new().with_password(source_password);
        let mut source_file = File::create(&source).unwrap();
        source_database.save(&mut source_file, key).unwrap();
        let source_bytes = fs::read(&source).unwrap();

        let export: Value = serde_json::json!({
            "folders": [{"id":"folder-1","name":"Personal/Email"}],
            "collections": [{"id":"collection-1","name":"Engineering/Servers"}],
            "items":[
                {"type":1,"name":"Personal Login","folderId":"folder-1","login":{"username":"me","password":"secret","uris":[{"uri":"https://example.invalid"}],"totp":"synthetic-totp"}},
                {"type":1,"name":"Server Login","organizationId":"org-1","collectionIds":["collection-1"],"attachments":[{"id":"attachment-1","fileName":"server.txt"}],"login":{"username":"root","password":"secret"}},
                {"type":3,"name":"Synthetic Card","card":{"cardholderName":"Test","number":"1234","expMonth":"01","expYear":"2099","brand":"Visa","code":"123"}},
                {"type":4,"name":"Synthetic Identity","identity":{"username":"test","email":"test@example.invalid"}},
                {"type":2,"name":"Synthetic Note","notes":"synthetic notes"}
            ]
        });
        let backup = dir.path().join("backup.kdbx");
        let mut attachment_data = BTreeMap::new();
        attachment_data.insert(
            "attachment-1".to_string(),
            ("server.txt".to_string(), b"server attachment".to_vec()),
        );
        let result = backup_vaultwarden_to_keepass_with_attachments(
            &export,
            &backup,
            "backup-password",
            None,
            false,
            &attachment_data,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(result.counts["logins"], 2);
        assert_eq!(result.counts["cards"], 1);
        assert_eq!(result.counts["identities"], 1);
        assert_eq!(result.counts["secure_notes"], 1);
        assert_eq!(result.counts["attachments"], 1);
        assert_eq!(fs::read(&source).unwrap(), source_bytes);

        let backup_database = open_database(&backup, "backup-password", None).unwrap();
        let mut titles = Vec::new();
        walk_entries(backup_database.root(), &mut |entry| {
            if let Some(title) = entry.get(fields::TITLE) {
                titles.push(title.to_string());
            }
        });
        assert!(titles.contains(&"Personal Login".to_string()));
        assert!(titles.contains(&"Server Login".to_string()));
        let root = backup_database.root();
        let engineering = root
            .groups()
            .find(|group| group.name == "Engineering")
            .unwrap();
        let servers = engineering
            .groups()
            .find(|group| group.name == "Servers")
            .unwrap();
        let server = servers.entries().next().unwrap();
        assert_eq!(server.get_title(), Some("Server Login"));
        let (name, attachment) = server.attachments_named().next().unwrap();
        assert_eq!(name, "server.txt");
        assert_eq!(attachment.get(), b"server attachment");
    }
}
