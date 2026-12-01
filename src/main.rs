use anyhow::{Result, bail};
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
