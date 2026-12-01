use anyhow::{Context, Result, bail};
use clap::Parser;
use mirrorvault::{config, keepass, security};
use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::collections::BTreeMap;

#[derive(Debug, Parser)]
#[command(
    name = "mirrorvault",
    about = "Prototype KeePass to Vaultwarden mirror"
)]
struct Cli {
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long)]
    db_dir: Option<PathBuf>,
    #[arg(long)]
    password: Option<String>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long, default_value = "exports")]
    output_dir: PathBuf,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    vault_url: Option<String>,
    #[arg(long)]
    api_key: Option<String>,
    #[arg(long)]
    org_name: Option<String>,
    #[arg(long)]
    org_id: Option<String>,
    #[arg(long, default_value = "config.json")]
    config_file: PathBuf,
    #[arg(long)]
    bw_cli: bool,
    #[arg(long)]
    bw_attachments: bool,
    #[arg(long)]
    vaultwarden_to_keepass: bool,
    #[arg(long)]
    backup_db: Option<PathBuf>,
    #[arg(long)]
    overwrite_backup: bool,
}

fn iter_kdbx_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            return Ok(vec![path.to_path_buf()]);
        }
        bail!("No .kdbx files found at: {}", path.display());
    }
    if !path.is_dir() {
        bail!("No .kdbx files found at: {}", path.display());
    }
    let mut found = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

fn require_no_passkeys(path: &Path, password: &str, key_file: Option<&Path>) -> Result<()> {
    let database = keepass::open_database(path, password, key_file)?;
    let count = keepass::count_passkeys(&database);
    if count > 0 {
        bail!(
            "Import stopped: {} KeePassXC passkey entr{} cannot be migrated as usable Vaultwarden passkeys by the supported import path. No Vaultwarden changes were made. Keep the source database and transfer these credentials using a passkey-compatible provider workflow.",
            count,
            if count == 1 { "y" } else { "ies" }
        );
    }
    Ok(())
}

fn configure_bw_server(url: &str, cli: &str) -> Result<()> {
    security::validate_vaultwarden_url(url)?;
    let _ = Command::new(cli).args(["config", "server", url]).status();
    let status = Command::new(cli).args(["status"]).output()?;
    if !status.status.success() {
        bail!("Bitwarden CLI is not ready. Configure and unlock it before retrying.");
    }
    let text = String::from_utf8_lossy(&status.stdout);
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    let server_url = json.get("serverUrl").and_then(|v| v.as_str());
    if server_url.is_none() {
        bail!("Could not verify the Bitwarden CLI server.");
    }
    let configured = security::normalized_server_url(url)?;
    let actual = security::normalized_server_url(server_url.unwrap())?;
    if configured != actual {
        bail!(
            "Bitwarden CLI is configured for {}, not the configured Vaultwarden URL {}.",
            server_url.unwrap(),
            url
        );
    }
    Ok(())
}

fn import_with_bw(
    path: &Path,
    password: &str,
    key_file: Option<&Path>,
    url: &str,
    org_id: Option<&str>,
    bw: &str,
    temp_dir: &Path,
    key_dir: &Path,
) -> Result<()> {
    require_no_passkeys(path, password, key_file)?;
    if !security::command_exists(bw) {
        bail!(
            "Bitwarden CLI not found. Install it, configure the Vaultwarden server, unlock it, then rerun with --bw-cli."
        );
    }
    configure_bw_server(url, bw)?;
    if !security::command_exists("keepassxc-cli") {
        bail!("keepassxc-cli is required for the supported encrypted import path.");
    }
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let run_dir = temp_dir.join(format!(
        "keepass-import-{}-{}",
        path.file_stem().unwrap_or_default().to_string_lossy(),
        timestamp
    ));
    std::fs::create_dir_all(&run_dir)?;
    let (identity, recipient) = security::generate_age_identity()?;
    let xml_path = run_dir.join("keepass.xml.age");
    let mut export = Command::new("keepassxc-cli");
    export.arg("export").arg("-q");
    if let Some(key_file) = key_file {
        export.args(["-k"]).arg(key_file);
    }
    export.args(["-f", "xml"]).arg(path);
    export.stdin(std::process::Stdio::piped());
    export.stdout(std::process::Stdio::piped());
    let mut child = export.spawn()?;
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{}\n", password).as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("KeePassXC export failed.");
    }
    security::encrypt_bytes(&output.stdout, &xml_path, &recipient)?;
    security::sign_and_verify(&xml_path, key_dir)?;
    let decrypted = security::decrypt_file(&xml_path, &identity)?;
    let mut command = vec![bw.to_string(), "import".to_string()];
    if let Some(org_id) = org_id {
        command.push("--organizationid".to_string());
        command.push(org_id.to_string());
    }
    command.push("keepass2xml".to_string());
    command.push("{fifo}".to_string());
    security::run_with_fifo(&command, &decrypted, &run_dir, "keepass.xml")?;
    let _ = Command::new(bw).arg("sync").status();
    let _ = std::fs::remove_dir_all(&run_dir);
    Ok(())
}

fn attach_preserved_data(
    path: &Path,
    password: &str,
    key_file: Option<&Path>,
    url: &str,
    org_id: Option<&str>,
    bw: &str,
    temp_dir: &Path,
    key_dir: &Path,
) -> Result<serde_json::Value> {
    require_no_passkeys(path, password, key_file)?;
    if !security::command_exists(bw) {
        bail!("Bitwarden CLI not found.");
    }
    if env::var_os("BW_SESSION").is_none() {
        bail!("Export BW_SESSION=\"$(bw unlock --raw)\" before attaching data.");
    }
    configure_bw_server(url, bw)?;

    let database = keepass::open_database(path, password, key_file)?;
    let entries = keepass::collect_preserved_entries(&database);
    let mut list_command = vec![
        bw.to_string(),
        "list".to_string(),
        "items".to_string(),
        "--raw".to_string(),
    ];
    if let Some(org_id) = org_id {
        list_command.extend(["--organizationid".to_string(), org_id.to_string()]);
    }
    let output = Command::new(&list_command[0])
        .args(&list_command[1..])
        .output()?;
    if !output.status.success() {
        bail!("Bitwarden CLI item listing failed.");
    }
    let imported: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).context("invalid Bitwarden item JSON")?;
    let mut candidates: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for item in imported {
        if org_id.is_none() && item.get("organizationId").is_some() {
            continue;
        }
        let login = item.get("login").and_then(|v| v.as_object());
        let uri = login
            .and_then(|login| login.get("uris"))
            .and_then(|uris| uris.as_array())
            .and_then(|uris| uris.first())
            .and_then(|uri| uri.get("uri"))
            .and_then(|uri| uri.as_str())
            .unwrap_or("");
        let key = keepass::item_match_key(
            item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            login
                .and_then(|login| login.get("username"))
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            uri,
        );
        candidates.entry(key).or_default().push(item);
    }

    std::fs::create_dir_all(temp_dir)?;
    let staging = tempfile::Builder::new()
        .prefix("keepass-vaultwarden-")
        .tempdir_in(temp_dir)
        .context("could not create attachment staging directory")?;
    let (identity, recipient) = security::generate_age_identity()?;
    let mut uploaded = 0usize;
    let mut skipped = 0usize;
    let mut sequence = 0usize;

    for entry in entries {
        let key = keepass::item_match_key(&entry.title, &entry.username, &entry.url);
        let Some(matches) = candidates.get_mut(&key) else {
            continue;
        };
        let Some(item) = matches.first().cloned() else {
            continue;
        };
        matches.remove(0);
        let item_id = item
            .get("id")
            .and_then(|v| v.as_str())
            .context("matched Vaultwarden item has no id")?;
        let existing_names: std::collections::HashSet<String> = item
            .get("attachments")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|attachment| attachment.get("fileName").and_then(|v| v.as_str()))
            .map(str::to_string)
            .collect();

        let mut uploads = entry.attachments;
        if let Some(history) = entry.history {
            sequence += 1;
            uploads.push((format!("keepass-history-{sequence}.json"), history));
        }

        for (name, bytes) in uploads {
            if existing_names.contains(&name) {
                skipped += 1;
                continue;
            }
            let attachment_dir = tempfile::Builder::new()
                .prefix(".entry-")
                .tempdir_in(staging.path())
                .context("could not create encrypted attachment directory")?;
            let encrypted = attachment_dir.path().join("data.age");
            security::encrypt_bytes(&bytes, &encrypted, &recipient)?;
            security::sign_and_verify(&encrypted, key_dir)?;
            let plaintext = security::decrypt_file(&encrypted, &identity)?;
            let command = vec![
                bw.to_string(),
                "--quiet".to_string(),
                "create".to_string(),
                "attachment".to_string(),
                "--file".to_string(),
                "{fifo}".to_string(),
                "--itemid".to_string(),
                item_id.to_string(),
            ];
            security::run_with_fifo(&command, &plaintext, staging.path(), &name)?;
            uploaded += 1;
        }
    }

    Ok(serde_json::json!({"uploaded": uploaded, "skipped": skipped}))
}

fn resolve_mode(cli: &Cli, config: &config::Config) -> Result<String> {
    let mode = if cli.vaultwarden_to_keepass {
        "vaultwarden_to_keepass"
    } else {
        let value = config::value(&config.global, "mode")
            .unwrap_or_else(|| "keepass_to_vaultwarden".to_string());
        return match value.to_lowercase().replace('-', "_").as_str() {
            "bw_to_keepass" | "bitwarden_to_keepass" | "vaultwarden_to_keepass" => Ok("vaultwarden_to_keepass".to_string()),
            "keepass_to_bw" | "keepass_to_bitwarden" | "keepass_to_vaultwarden" => Ok("keepass_to_vaultwarden".to_string()),
            _ => bail!("Unsupported global.mode. Use 'vaultwarden_to_keepass' or 'keepass_to_vaultwarden'."),
        };
    };
    let normalized = mode.to_lowercase().replace('-', "_");
    match normalized.as_str() {
        "bw_to_keepass" | "bitwarden_to_keepass" | "vaultwarden_to_keepass" => Ok("vaultwarden_to_keepass".to_string()),
        "keepass_to_bw" | "keepass_to_bitwarden" | "keepass_to_vaultwarden" => Ok("keepass_to_vaultwarden".to_string()),
        _ => bail!("Unsupported global.mode. Use 'vaultwarden_to_keepass' or 'keepass_to_vaultwarden'."),
    }
}

fn export_name(database: &BTreeMap<String, serde_json::Value>, globals: &BTreeMap<String, serde_json::Value>, fallback: &str) -> String {
    config::database_value(database, globals, "vaultwarden_organization_name")
        .or_else(|| config::database_value(database, globals, "vaultwarden_organization_id"))
        .or_else(|| config::database_value(database, globals, "vaultwarden_username"))
        .or_else(|| config::database_value(database, globals, "vaultwarden_email"))
        .unwrap_or_else(|| fallback.to_string())
}

fn merge_attachment_metadata(vault_export: &mut serde_json::Value, live_items: &[serde_json::Value]) {
    let live_by_id: BTreeMap<String, &serde_json::Value> = live_items.iter()
        .filter_map(|item| item.get("id").and_then(|v| v.as_str()).map(|id| (id.to_string(), item)))
        .collect();
    if let Some(items) = vault_export.get_mut("items").and_then(|v| v.as_array_mut()) {
        for item in items {
            if let Some(id) = item.get("id").and_then(|v| v.as_str())
                && let Some(live) = live_by_id.get(id)
                && let Some(attachments) = live.get("attachments")
            {
                item.as_object_mut().unwrap().insert("attachments".to_string(), attachments.clone());
            }
        }
    }
}

fn reverse_backup(
    label: &str,
    output_dir: &Path,
    temp_dir: &Path,
    key_dir: &Path,
    backup_db: &Path,
    keepass_password: &str,
    keepass_key_file: Option<&Path>,
    vault_url: Option<&str>,
    organization_name: Option<&str>,
    organization_id: Option<&str>,
    bw: &str,
    dry_run: bool,
    overwrite: bool,
) -> Result<serde_json::Value> {
    if !security::command_exists(bw) {
        bail!("Bitwarden CLI not found. Install it, configure the Vaultwarden server, unlock it, then rerun.");
    }
    if env::var_os("BW_SESSION").is_none() {
        bail!("Export BW_SESSION=\"$(bw unlock --raw)\" before running a Vaultwarden backup.");
    }
    if let Some(url) = vault_url {
        configure_bw_server(url, bw)?;
    }
    let status = Command::new(bw).arg("status").output()?;
    if !status.status.success() {
        bail!("Bitwarden CLI is not ready. Configure and unlock it before retrying.");
    }

    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let run_dir = temp_dir.join(format!("vaultwarden-{}-{}", keepass::slugify(label), timestamp));
    std::fs::create_dir_all(&run_dir)?;
    let result = (|| -> Result<serde_json::Value> {
        let resolved_org_id = if organization_id.is_some() {
            organization_id.map(str::to_string)
        } else if let Some(name) = organization_name {
            let listed = Command::new(bw).args(["list", "organizations", "--raw"]).output()?;
            if !listed.status.success() {
                bail!("Could not list Vaultwarden organizations.");
            }
            let organizations: Vec<serde_json::Value> = serde_json::from_slice(&listed.stdout)?;
            organizations.iter().find_map(|organization| {
                let org_name = organization.get("name").and_then(|v| v.as_str());
                let org_id = organization.get("id").and_then(|v| v.as_str());
                if org_name == Some(name) || org_id == Some(name) { org_id.map(str::to_string) } else { None }
            }).or_else(|| {
                // Preserve the existing CLI error as a result for the caller.
                None
            })
        } else {
            None
        };
        if organization_name.is_some() && resolved_org_id.is_none() {
            bail!("Could not find Vaultwarden organization named {:?}.", organization_name);
        }
        let (identity, recipient) = security::generate_age_identity()?;
        let export_path = run_dir.join(format!("vaultwarden-export-{}.json.age", keepass::slugify(label)));
        let mut export_command = vec![bw.to_string(), "--raw".to_string(), "export".to_string(), "--format".to_string(), "json".to_string()];
        if let Some(org_id) = resolved_org_id.as_deref() {
            export_command.push("--organizationid".to_string());
            export_command.push(org_id.to_string());
        }
        let export_output = Command::new(&export_command[0]).args(&export_command[1..]).output()?;
        if !export_output.status.success() {
            bail!("Vaultwarden export failed.");
        }
        security::encrypt_bytes(&export_output.stdout, &export_path, &recipient)?;
        security::sign_and_verify(&export_path, key_dir)?;
        let mut vault_export: serde_json::Value = serde_json::from_slice(&security::decrypt_file(&export_path, &identity)?)?;

        let mut list_command = vec![bw.to_string(), "list".to_string(), "items".to_string(), "--raw".to_string()];
        if let Some(org_id) = resolved_org_id.as_deref() {
            list_command.push("--organizationid".to_string());
            list_command.push(org_id.to_string());
        }
        let listed = Command::new(&list_command[0]).args(&list_command[1..]).output()?;
        if listed.status.success()
            && let Ok(live_items) = serde_json::from_slice::<Vec<serde_json::Value>>(&listed.stdout)
        {
            merge_attachment_metadata(&mut vault_export, &live_items);
        }
        if resolved_org_id.is_none() {
            if let Some(items) = vault_export.get_mut("items").and_then(|v| v.as_array_mut()) {
                items.retain(|item| item.get("organizationId").and_then(|v| v.as_str()).is_none());
            }
        }

        let summary = keepass::summarize_vaultwarden_export(&vault_export);
        let final_backup = keepass::timestamp_path(backup_db, &timestamp);
        if dry_run {
            return Ok(serde_json::json!({
                "dry_run": true,
                "export_deleted": true,
                "planned_backup": final_backup.to_string_lossy(),
                "summary": summary
            }));
        }

        let mut attachment_data = BTreeMap::new();
        if let Some(items) = vault_export.get("items").and_then(|v| v.as_array()) {
            for item in items {
                let item_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(list) = item.get("attachments").and_then(|v| v.as_array()) {
                    for attachment in list {
                        let attachment_id = attachment.get("id").and_then(|v| v.as_str())
                            .or_else(|| attachment.get("fileName").and_then(|v| v.as_str()))
                            .unwrap_or("");
                        if attachment_id.is_empty() || item_id.is_empty() {
                            continue;
                        }
                        let mut command = vec![bw.to_string(), "get".to_string(), "attachment".to_string(), attachment_id.to_string(), "--itemid".to_string(), item_id.to_string(), "--raw".to_string()];
                        if let Some(org_id) = resolved_org_id.as_deref() {
                            command.push("--organizationid".to_string());
                            command.push(org_id.to_string());
                        }
                        let downloaded = Command::new(&command[0]).args(&command[1..]).output()?;
                        if !downloaded.status.success() {
                            bail!("Vaultwarden attachment download failed.");
                        }
                        let staged = run_dir.join(format!("attachment-{}.age", attachment_id));
                        security::encrypt_bytes(&downloaded.stdout, &staged, &recipient)?;
                        security::sign_and_verify(&staged, key_dir)?;
                        let plaintext = security::decrypt_file(&staged, &identity)?;
                        let filename = attachment.get("fileName").and_then(|v| v.as_str())
                            .or_else(|| attachment.get("name").and_then(|v| v.as_str()))
                            .unwrap_or(attachment_id);
                        attachment_data.insert(attachment_id.to_string(), (filename.to_string(), plaintext));
                    }
                }
            }
        }

        let temp_backup = run_dir.join(final_backup.file_name().unwrap_or_default());
        let result = keepass::backup_vaultwarden_to_keepass_with_attachments(
            &vault_export,
            &temp_backup,
            keepass_password,
            keepass_key_file,
            overwrite,
            &attachment_data,
        )?;
        std::fs::create_dir_all(output_dir)?;
        if let Some(parent) = final_backup.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if final_backup.exists() && !overwrite {
            bail!("{} already exists. Pass --overwrite-backup to replace it.", final_backup.display());
        }
        std::fs::copy(&temp_backup, &final_backup)?;
        let mut json = serde_json::to_value(&result)?;
        json.as_object_mut().unwrap().insert("planned_backup".to_string(), serde_json::json!(final_backup.to_string_lossy()));
        Ok(json)
    })();
    let _ = std::fs::remove_dir_all(&run_dir);
    result
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.bw_attachments && cli.dry_run {
        bail!("--bw-attachments cannot be combined with --dry-run.");
    }
    let config = config::load_config(&cli.config_file)?;
    let globals = &config.global;
    let vault_url = cli
        .vault_url
        .clone()
        .or_else(|| config::value(globals, "vaultwarden_url"));
    let bw = config::value(globals, "bw_cli").unwrap_or_else(|| "bw".to_string());
    let temp_dir = config::value(globals, "temp_dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("temp"));
    let key_dir = config::value(globals, "key_dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("keys"));
    let output_dir = if cli.output_dir == PathBuf::from("exports") {
        config::value(globals, "output_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| cli.output_dir.clone())
    } else {
        cli.output_dir.clone()
    };

    let mode = resolve_mode(&cli, &config)?;
    if mode == "vaultwarden_to_keepass" && (cli.bw_cli || cli.bw_attachments) {
        bail!("--bw-cli and --bw-attachments require global.mode 'keepass_to_vaultwarden'.");
    }
    if mode == "vaultwarden_to_keepass" {
        let mut entries: Vec<BTreeMap<String, serde_json::Value>> = config.keepass_databases.clone();
        if entries.is_empty() {
            entries.push(BTreeMap::new());
        }
        let mut results = Vec::new();
        for (index, database) in entries.iter().enumerate() {
            let label = format!("{}",
                config::database_value(database, globals, "vaultwarden_organization_name")
                    .or_else(|| config::database_value(database, globals, "vaultwarden_username"))
                    .or_else(|| config::database_value(database, globals, "vaultwarden_email"))
                    .unwrap_or_else(|| (index + 1).to_string())
            );
            let export_name = export_name(database, globals, &label);
            let password = cli.password.clone()
                .or_else(|| config::database_value(database, globals, "keepass_password"))
                .unwrap_or_default();
            if password.is_empty() {
                bail!("Set keepass_password for database {} or pass --password for the backup KDBX.", label);
            }
            let configured_backup = cli.backup_db.clone()
                .or_else(|| config::database_value(database, globals, "keepass_backup_path").map(PathBuf::from))
                .unwrap_or_else(|| output_dir.join(format!("{}.kdbx", keepass::slugify(&export_name))));
            let key_file = cli.key_file.clone()
                .or_else(|| config::database_value(database, globals, "keepass_key_file").map(PathBuf::from));
            let organization_name = cli.org_name.clone()
                .or_else(|| config::database_value(database, globals, "vaultwarden_organization_name"));
            let organization_id = cli.org_id.clone()
                .or_else(|| config::database_value(database, globals, "vaultwarden_organization_id"));
            let mut result = reverse_backup(
                &export_name,
                &output_dir,
                &temp_dir,
                &key_dir,
                &configured_backup,
                &password,
                key_file.as_deref(),
                vault_url.as_deref(),
                organization_name.as_deref(),
                organization_id.as_deref(),
                &bw,
                cli.dry_run,
                cli.overwrite_backup,
            )?;
            result.as_object_mut().unwrap().insert("database_config".to_string(), serde_json::json!(label));
            result.as_object_mut().unwrap().insert("vaultwarden_export_name".to_string(), serde_json::json!(export_name));
            results.push(result);
        }
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"databases": results}))?);
        return Ok(());
    }

    let mut databases = Vec::new();
    if let Some(db) = &cli.db {
        databases.extend(iter_kdbx_files(db)?);
    } else if let Some(dir) = &cli.db_dir {
        databases.extend(iter_kdbx_files(dir)?);
    } else {
        for database in &config.keepass_databases {
            if let Some(path) = config::value(database, "keepass_path")
                .or_else(|| config::value(database, "keepass_paths"))
            {
                databases.extend(iter_kdbx_files(Path::new(&path))?);
            }
        }
    }
    if databases.is_empty() {
        bail!(
            "Define keepass_databases in config.json, or pass --db/--db-dir for a single database."
        );
    }

    if cli.bw_attachments {
        if databases.len() != 1 {
            bail!("--bw-attachments requires exactly one KDBX.");
        }
        let password = cli.password.clone().unwrap_or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "keepass_password"))
                .unwrap_or_default()
        });
        let key_file = cli.key_file.clone().or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "keepass_key_file"))
                .map(PathBuf::from)
        });
        let org_id = cli.org_id.clone().or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "vaultwarden_organization_id"))
        });
        let result = attach_preserved_data(
            &databases[0],
            &password,
            key_file.as_deref(),
            vault_url.as_deref().unwrap_or_default(),
            org_id.as_deref(),
            &bw,
            &temp_dir,
            &key_dir,
        )?;
        println!(
            "{}",
            serde_json::json!({"databases":[{"database":databases[0].file_stem().unwrap_or_default().to_string_lossy(),"uploaded":result["uploaded"],"skipped":result["skipped"],"organization_id":org_id}]})
        );
        return Ok(());
    }

    if cli.bw_cli {
        if cli.dry_run {
            bail!("--bw-cli cannot be combined with --dry-run.");
        }
        if databases.len() != 1 {
            bail!("--bw-cli requires exactly one KDBX.");
        }
        let password = cli.password.clone().unwrap_or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "keepass_password"))
                .unwrap_or_default()
        });
        let org_id = cli.org_id.clone().or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "vaultwarden_organization_id"))
        });
        import_with_bw(
            &databases[0],
            &password,
            cli.key_file.as_deref(),
            vault_url.as_deref().unwrap_or_default(),
            org_id.as_deref(),
            &bw,
            &temp_dir,
            &key_dir,
        )?;
        println!(
            "{}",
            serde_json::json!({"databases":[{"database":databases[0].file_stem().unwrap_or_default().to_string_lossy(),"imported":true,"organization_id":org_id}]})
        );
        return Ok(());
    }

    let mut report = Vec::new();
    for path in databases {
        let password = cli.password.clone().unwrap_or_else(|| {
            config
                .keepass_databases
                .first()
                .and_then(|db| config::database_value(db, globals, "keepass_password"))
                .unwrap_or_default()
        });
        let summary = keepass::summarize_database(&path, &password, cli.key_file.as_deref())?;
        report.push(summary);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({"databases":report}))?
    );

    let _ = output_dir;
    Ok(())
}
