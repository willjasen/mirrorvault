use ::keepass::Database;
use anyhow::{Context, Result, bail};
use clap::Parser;
use mirrorvault::{config, keepass, security};
use std::path::{Path, PathBuf};
use std::process::Command;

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
    refuse_passkeys(&database)
}

fn refuse_passkeys(database: &Database) -> Result<()> {
    let count = keepass::count_passkeys(database);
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
    let text = String::from_utf8(status.stdout).context("Bitwarden CLI status was not UTF-8")?;
    verify_bw_status(&text, url)
}

fn verify_bw_status(status_text: &str, url: &str) -> Result<()> {
    let json: serde_json::Value =
        serde_json::from_str(status_text).context("Could not parse Bitwarden CLI status.")?;
    if json.get("status").and_then(|value| value.as_str()) != Some("unlocked") {
        bail!("Bitwarden CLI is locked. Unlock it before retrying.");
    }
    let server_url = json
        .get("serverUrl")
        .and_then(|value| value.as_str())
        .context("Could not verify the Bitwarden CLI server.")?;
    let configured = security::normalized_server_url(url)?;
    let actual = security::normalized_server_url(server_url)?;
    if configured != actual {
        bail!(
            "Bitwarden CLI is configured for {}, not the configured Vaultwarden URL {}.",
            server_url,
            url
        );
    }
    Ok(())
}

fn with_private_staging_dir<T>(
    temp_dir: &Path,
    operation: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    std::fs::create_dir_all(temp_dir)?;
    let staging = tempfile::Builder::new()
        .prefix("keepass-import-")
        .tempdir_in(temp_dir)
        .context("could not create private import staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o700))?;
    }

    let result = operation(staging.path());
    let cleanup = staging.close();
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error).context("could not clean up import staging directory"),
        (Err(error), Err(cleanup_error)) => Err(error).context(format!(
            "could not clean up import staging directory: {cleanup_error}"
        )),
    }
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
    with_private_staging_dir(temp_dir, |run_dir| {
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
        security::write_child_stdin(
            &mut child,
            format!("{}\n", password).as_bytes(),
            "failed to provide KeePass password",
        )?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            bail!("KeePassXC export failed.");
        }
        security::encrypt_bytes(&output.stdout, &xml_path, &recipient)?;
        security::sign_file(&xml_path, key_dir)?;
        let decrypted = security::decrypt_verified_file(&xml_path, &identity, key_dir)?;
        let mut command = vec![bw.to_string(), "import".to_string()];
        if let Some(org_id) = org_id {
            command.push("--organizationid".to_string());
            command.push(org_id.to_string());
        }
        command.push("keepass2xml".to_string());
        command.push("{fifo}".to_string());
        security::run_with_fifo(&command, &decrypted, run_dir, "keepass.xml")?;
        let status = Command::new(bw).arg("sync").status()?;
        if !status.success() {
            bail!("Bitwarden CLI sync failed after import.");
        }
        Ok(())
    })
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

    if cli.vaultwarden_to_keepass {
        bail!("The Rust reverse backup workflow is not implemented yet.");
    }
    if cli.bw_attachments {
        bail!("The Rust attachment/history synchronization workflow is not implemented yet.");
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

#[cfg(test)]
mod tests {
    use super::*;
    use ::keepass::db::fields;

    #[test]
    fn bitwarden_status_requires_unlocked_session_and_matching_server() {
        assert!(
            verify_bw_status(
                r#"{"status":"locked","serverUrl":"https://vault.example.test"}"#,
                "https://vault.example.test"
            )
            .is_err()
        );
        assert!(
            verify_bw_status(
                r#"{"status":"unlocked","serverUrl":"https://wrong.example.test"}"#,
                "https://vault.example.test"
            )
            .is_err()
        );
        assert!(
            verify_bw_status(
                r#"{"status":"unlocked","serverUrl":"https://vault.example.test/"}"#,
                "https://vault.example.test"
            )
            .is_ok()
        );
    }

    #[test]
    fn private_staging_directory_is_cleaned_on_success_and_failure() {
        let root = tempfile::tempdir().unwrap();
        for fail in [false, true] {
            let mut staging_path = None;
            let result = with_private_staging_dir(root.path(), |path| {
                staging_path = Some(path.to_path_buf());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                        0o700
                    );
                }
                if fail {
                    bail!("synthetic staging failure");
                }
                Ok(())
            });
            assert_eq!(result.is_err(), fail);
            assert!(!staging_path.unwrap().exists());
        }
    }

    #[test]
    fn passkey_refusal_precedes_external_checks_and_staging() {
        let root = tempfile::tempdir().unwrap();
        let database_path = root.path().join("synthetic.kdbx");
        let staging_path = root.path().join("staging");
        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic passkey");
            entry.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", "synthetic-id");
        });
        assert!(refuse_passkeys(&database).is_err());

        let error = import_with_bw(
            &database_path,
            "",
            None,
            "http://invalid.example.test",
            None,
            "missing-bw-cli",
            &staging_path,
            &root.path().join("keys"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("could not open"));
        assert!(!staging_path.exists());
    }
}
