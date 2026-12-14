use ::keepass::Database;
use anyhow::{Context, Result, bail};
use clap::Parser;
use mirrorvault::{config, keepass, report, security};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    key_file: Option<PathBuf>,
    #[arg(long)]
    output_dir: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    vault_url: Option<String>,
    #[arg(long)]
    org_name: Option<String>,
    #[arg(long)]
    org_id: Option<String>,
    #[arg(long, default_value = "config.json.age")]
    config_file: PathBuf,
    #[arg(
        long,
        help = "Encrypt config JSON from stdin using the Keychain identity, then exit"
    )]
    encrypt_config: bool,
    #[arg(
        long,
        help = "Generate an in-memory age identity on stdout for a pipe handoff; never redirect to disk"
    )]
    generate_age_identity: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    KeepassToVaultwarden,
    VaultwardenToKeepass,
}

impl Mode {
    fn resolve(config_mode: Option<&str>, cli: &Cli) -> Result<Self> {
        let configured = if cli.vaultwarden_to_keepass {
            "vaultwarden_to_keepass"
        } else {
            config_mode.unwrap_or("keepass_to_vaultwarden")
        };
        let normalized = configured.trim().to_ascii_lowercase().replace('-', "_");
        let mode = match normalized.as_str() {
            "bw_to_keepass" | "bitwarden_to_keepass" | "vaultwarden_to_keepass" => {
                Self::VaultwardenToKeepass
            }
            "keepass_to_bw" | "keepass_to_bitwarden" | "keepass_to_vaultwarden" => {
                Self::KeepassToVaultwarden
            }
            _ => bail!(
                "Unsupported global.mode. Use 'vaultwarden_to_keepass' or 'keepass_to_vaultwarden'."
            ),
        };
        if mode == Self::VaultwardenToKeepass && (cli.bw_cli || cli.bw_attachments) {
            bail!("--bw-cli and --bw-attachments require global.mode 'keepass_to_vaultwarden'.");
        }
        Ok(mode)
    }
}

#[derive(Debug, Clone)]
struct SourceDatabase {
    config_index: usize,
    path: PathBuf,
    password: String,
    key_file: Option<PathBuf>,
    organization_name: Option<String>,
    organization_id: Option<String>,
}

fn iter_kdbx_files(path: &Path) -> Result<Vec<PathBuf>> {
    security::validate_untrusted_path(path)?;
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
    let configure = Command::new(cli)
        .args(["config", "server", url])
        .output()
        .with_context(|| format!("could not run {cli} config server"))?;
    let configure_output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&configure.stdout),
        String::from_utf8_lossy(&configure.stderr)
    );
    if !configure.status.success()
        && !configure_output.contains("Logout required before server config update")
    {
        bail!("Could not configure the Bitwarden CLI server. Check the CLI and its login state.");
    }
    let status = Command::new(cli)
        .args(["status"])
        .output()
        .with_context(|| format!("could not run {cli} status"))?;
    if !status.status.success() {
        bail!("Bitwarden CLI status failed. Configure and unlock it before retrying.");
    }
    let text = String::from_utf8(status.stdout).context("Bitwarden CLI status was not UTF-8")?;
    verify_bw_status(&text, url)
}

fn verify_bw_status(status_text: &str, url: &str) -> Result<()> {
    verify_bw_status_for_server(status_text, Some(url))
}

fn verify_bw_status_for_server(status_text: &str, url: Option<&str>) -> Result<()> {
    let json: Value =
        serde_json::from_str(status_text).context("Could not parse Bitwarden CLI status.")?;
    let server_url = json
        .get("serverUrl")
        .and_then(Value::as_str)
        .context("Could not verify the Bitwarden CLI server URL.")?;
    if let Some(url) = url {
        let configured = security::normalized_server_url(url)?;
        let actual = security::normalized_server_url(server_url)?;
        if configured != actual {
            bail!(
                "Bitwarden CLI is configured for an unexpected server. Log out, configure {}, and log in again.",
                url,
            );
        }
    }
    if json.get("status").and_then(Value::as_str) != Some("unlocked") {
        bail!("Bitwarden CLI is locked. Run `bw unlock` and retry with BW_SESSION set.");
    }
    Ok(())
}

fn with_private_staging_dir<T>(
    temp_dir: &Path,
    operation: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    std::fs::create_dir_all(temp_dir)?;
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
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

fn resolve_bw_org_id(
    organization_name: Option<&str>,
    organization_id: Option<&str>,
    bw: &str,
) -> Result<Option<String>> {
    if let Some(id) = organization_id.filter(|value| !value.is_empty()) {
        validate_bw_identifier(id, "organization")?;
        return Ok(Some(id.to_string()));
    }
    let Some(name) = organization_name.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let listed = Command::new(bw)
        .args(["list", "organizations", "--raw"])
        .output()
        .with_context(|| format!("could not list organizations with {bw}"))?;
    if !listed.status.success() {
        bail!("Could not list Vaultwarden organizations. Unlock the Bitwarden CLI and retry.");
    }
    let organizations: Vec<Value> = serde_json::from_slice(&listed.stdout)
        .context("Could not parse organizations returned by the Bitwarden CLI.")?;
    let org_id = find_bw_org_id(name, &organizations);
    let org_id = org_id.ok_or_else(|| {
        anyhow::anyhow!("Could not find Vaultwarden organization named {name:?}.")
    })?;
    validate_bw_identifier(&org_id, "organization")?;
    Ok(Some(org_id))
}

fn validate_bw_identifier(id: &str, kind: &str) -> Result<()> {
    let mut bytes = id.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("Invalid Vaultwarden {kind} identifier.");
    }
    Ok(())
}

fn find_bw_org_id(name: &str, organizations: &[Value]) -> Option<String> {
    organizations.iter().find_map(|organization| {
        let candidate_name = organization.get("name").and_then(Value::as_str);
        let candidate_id = organization.get("id").and_then(Value::as_str);
        (candidate_name == Some(name) || candidate_id == Some(name))
            .then(|| candidate_id.map(str::to_string))
            .flatten()
    })
}

fn import_keepass_xml_with_bw(
    xml: &str,
    bw: &str,
    organization_id: Option<&str>,
    temp_dir: &Path,
    key_dir: &Path,
) -> Result<()> {
    with_private_staging_dir(temp_dir, |run_dir| {
        let (identity, recipient) = &security::transfer_identities()?.vaultwarden;
        let xml_path = run_dir.join("keepass.xml.age");
        security::write_secure_temp_artifact(xml.as_bytes(), &xml_path, recipient, key_dir)?;
        let decrypted = security::decrypt_verified_file(&xml_path, identity, key_dir)?;
        let mut command = vec![bw.to_string(), "import".to_string()];
        if let Some(organization_id) = organization_id {
            command.push("--organizationid".to_string());
            command.push(organization_id.to_string());
        }
        command.push("keepass2xml".to_string());
        command.push("{fifo}".to_string());
        security::run_with_fifo(&command, &decrypted, run_dir, "keepass.xml")?;
        if !Command::new(bw)
            .arg("sync")
            .output()
            .context("could not run Bitwarden CLI sync")?
            .status
            .success()
        {
            bail!("Bitwarden CLI sync failed after import.");
        }
        Ok(())
    })
}

fn import_with_bw(
    source: &SourceDatabase,
    url: &str,
    bw: &str,
    temp_dir: &Path,
    key_dir: &Path,
) -> Result<Option<String>> {
    let database =
        keepass::open_database(&source.path, &source.password, source.key_file.as_deref())?;
    let passkey_count = keepass::count_passkeys(&database);
    if passkey_count > 0 && passkey_count != keepass::count_entries(&database) {
        bail!(
            "KeePassXC passkey import stopped: mixed databases containing both passkeys and ordinary entries are not supported by the native passkey route. No Vaultwarden changes were made."
        );
    }
    let passkey_json = if passkey_count > 0 {
        Some(keepass::build_vaultwarden_passkey_import(&database).map_err(|error| {
            anyhow::anyhow!(
                "Import stopped: unsupported or incomplete KeePassXC passkey data; {} No Vaultwarden changes were made.",
                error
            )
        })?)
    } else {
        None
    };
    let xml = if passkey_count == 0 {
        Some(keepass::bitwarden_keepass_xml(&database)?)
    } else {
        None
    };
    if !security::command_exists(bw) {
        bail!(
            "Bitwarden CLI not found. Install it, configure the Vaultwarden server, unlock it, then rerun with --bw-cli."
        );
    }
    configure_bw_server(url, bw)?;
    let org_id = resolve_bw_org_id(
        source.organization_name.as_deref(),
        source.organization_id.as_deref(),
        bw,
    )?;
    if let Some(passkey_json) = passkey_json {
        with_private_staging_dir(temp_dir, |run_dir| {
            let (identity, recipient) = &security::transfer_identities()?.vaultwarden;
            let import_path = run_dir.join("vaultwarden-passkeys.json.age");
            security::write_secure_temp_artifact(&passkey_json, &import_path, recipient, key_dir)?;
            let decrypted = security::decrypt_verified_file(&import_path, identity, key_dir)?;
            let mut command = vec![bw.to_string(), "import".to_string()];
            if let Some(org_id) = org_id.as_deref() {
                command.push("--organizationid".to_string());
                command.push(org_id.to_string());
            }
            command.push("bitwardenjson".to_string());
            command.push("{fifo}".to_string());
            security::run_with_fifo(&command, &decrypted, run_dir, "vaultwarden-passkeys.json")?;
            if !Command::new(bw)
                .arg("sync")
                .output()
                .context("could not run Bitwarden CLI sync")?
                .status
                .success()
            {
                bail!("Bitwarden CLI sync failed after native passkey import.");
            }
            Ok(())
        })?;
    } else {
        let xml = xml.context("KeePass XML was not generated for the non-passkey import.")?;
        import_keepass_xml_with_bw(&xml, bw, org_id.as_deref(), temp_dir, key_dir)?;
    }
    Ok(org_id)
}

fn source_databases(
    cli: &Cli,
    databases: &[BTreeMap<String, Value>],
    globals: &BTreeMap<String, Value>,
) -> Result<Vec<SourceDatabase>> {
    let configured = if databases.is_empty() {
        vec![BTreeMap::new()]
    } else {
        databases.to_vec()
    };
    let cli_paths: Vec<PathBuf> = cli.db.iter().chain(cli.db_dir.iter()).cloned().collect();
    let mut sources = Vec::new();
    for (config_index, database) in configured.into_iter().enumerate() {
        let paths: Vec<PathBuf> = if cli_paths.is_empty() {
            config::list_value(&database, &["keepass_paths", "keepass_path"])
                .into_iter()
                .map(PathBuf::from)
                .collect()
        } else {
            cli_paths.clone()
        };
        if paths.is_empty() {
            bail!(
                "Provide keepass_path for configured database {}, or pass --db/--db-dir.",
                config_index + 1
            );
        }
        let source_count = sources.len();
        for configured_path in paths {
            for path in iter_kdbx_files(&configured_path)? {
                sources.push(SourceDatabase {
                    config_index,
                    path,
                    password: config::database_value(&database, globals, "keepass_password")
                        .unwrap_or_default(),
                    key_file: cli.key_file.clone().or_else(|| {
                        config::database_value(&database, globals, "keepass_key_file")
                            .map(PathBuf::from)
                    }),
                    organization_name: cli.org_name.clone().or_else(|| {
                        config::database_value(&database, globals, "vaultwarden_organization_name")
                    }),
                    organization_id: cli.org_id.clone().or_else(|| {
                        if cli.org_name.is_some() {
                            None
                        } else {
                            config::database_value(
                                &database,
                                globals,
                                "vaultwarden_organization_id",
                            )
                        }
                    }),
                });
            }
        }
        if sources.len() == source_count {
            bail!(
                "No .kdbx files found for configured database {}.",
                config_index + 1
            );
        }
    }
    Ok(sources)
}

fn validate_source_cardinality(sources: &[SourceDatabase], operation: &str) -> Result<()> {
    let mut counts = BTreeMap::new();
    for source in sources {
        *counts.entry(source.config_index).or_insert(0) += 1;
    }
    if let Some((index, _)) = counts.iter().find(|(_, count)| **count != 1) {
        bail!(
            "{operation} requires exactly one KDBX for configured database {}.",
            index + 1
        );
    }
    Ok(())
}

fn attachment_name_exists(name: &str, existing_names: &std::collections::HashSet<String>) -> bool {
    existing_names.contains(name)
}

fn validate_attachment_filename(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        bail!("KeePass attachment filename cannot be represented safely; no upload was attempted.");
    }
    Ok(())
}

fn encode_rfc5987_filename(name: &str) -> String {
    name.as_bytes()
        .iter()
        .map(|byte| {
            if byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'&'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
            {
                char::from(*byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn decode_http_response(response: &[u8]) -> Result<(u16, Vec<u8>)> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("Bitwarden local API returned an invalid HTTP response")?;
    let headers = std::str::from_utf8(&response[..header_end])
        .context("Bitwarden local API returned invalid HTTP headers")?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .context("Bitwarden local API returned an invalid HTTP status")?;
    let body = &response[header_end + 4..];
    if headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    }) {
        let mut decoded = Vec::new();
        let mut offset = 0;
        loop {
            if offset > body.len() {
                bail!("Bitwarden local API returned malformed chunked data");
            }
            let line_end = body[offset..]
                .windows(2)
                .position(|window| window == b"\r\n")
                .map(|index| offset + index)
                .context("Bitwarden local API returned malformed chunked data")?;
            let size = std::str::from_utf8(&body[offset..line_end])
                .context("Bitwarden local API returned malformed chunk size")?
                .split(';')
                .next()
                .unwrap_or_default();
            let size = usize::from_str_radix(size, 16)
                .context("Bitwarden local API returned malformed chunk size")?;
            offset = line_end + 2;
            if size == 0 {
                break;
            }
            let end = offset
                .checked_add(size)
                .context("Bitwarden local API response was too large")?;
            let chunk_end = end
                .checked_add(2)
                .context("Bitwarden local API response was too large")?;
            if chunk_end > body.len() || &body[end..chunk_end] != b"\r\n" {
                bail!("Bitwarden local API returned malformed chunked data");
            }
            decoded.extend_from_slice(&body[offset..end]);
            offset = chunk_end;
        }
        return Ok((status, decoded));
    }

    let content_length = headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    if let Some(length) = content_length {
        if body.len() < length {
            bail!("Bitwarden local API returned an incomplete response");
        }
        return Ok((status, body[..length].to_vec()));
    }
    Ok((status, body.to_vec()))
}

#[cfg(unix)]
fn send_bw_serve_request(
    socket_path: &Path,
    method: &str,
    target: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)
        .context("could not connect to the private Bitwarden CLI socket")?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: localhost:8087\r\nConnection: close\r\n"
    )?;
    if let Some(content_type) = content_type {
        write!(stream, "Content-Type: {content_type}\r\n")?;
    }
    write!(stream, "Content-Length: {}\r\n\r\n", body.len())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    decode_http_response(&response)
}

#[cfg(unix)]
struct BwServe {
    child: Child,
    _socket_dir: tempfile::TempDir,
    socket_path: PathBuf,
}

#[cfg(unix)]
impl BwServe {
    fn start(bw: &str) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let socket_dir = tempfile::Builder::new()
            .prefix(".mv-")
            .tempdir_in("/tmp")
            .context("could not create private Bitwarden socket directory")?;
        std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let socket_path = socket_dir.path().join("socket");
        if socket_path.as_os_str().as_encoded_bytes().len() >= 100 {
            bail!("The system temporary path is too long for a private Bitwarden socket.");
        }
        let hostname = format!("unix://{}", socket_path.display());
        let child = Command::new(bw)
            .args(["serve", "--hostname", &hostname])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("could not start {bw} serve on a private Unix socket"))?;
        let mut server = Self {
            child,
            _socket_dir: socket_dir,
            socket_path,
        };

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match send_bw_serve_request(&server.socket_path, "GET", "/status", None, &[]) {
                Ok((200, _)) => {
                    std::fs::set_permissions(
                        &server.socket_path,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .context("could not restrict Bitwarden local API socket permissions")?;
                    return Ok(server);
                }
                Ok((status, _)) if Instant::now() >= deadline => {
                    bail!("Bitwarden local API did not become ready (HTTP {status}).");
                }
                Err(error) if Instant::now() >= deadline => {
                    return Err(error).context("Bitwarden local API did not become ready");
                }
                _ => {}
            }
            if let Some(status) = server
                .child
                .try_wait()
                .context("could not check Bitwarden local API process")?
            {
                bail!("Bitwarden local API exited before becoming ready ({status}).");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn upload_attachment(&self, item_id: &str, name: &str, bytes: &[u8]) -> Result<String> {
        upload_attachment_to_bw_serve(&self.socket_path, item_id, name, bytes)
    }
}

#[cfg(unix)]
fn upload_attachment_to_bw_serve(
    socket_path: &Path,
    item_id: &str,
    name: &str,
    bytes: &[u8],
) -> Result<String> {
    validate_attachment_filename(name)?;
    static BOUNDARY_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let boundary = loop {
        let candidate = format!(
            "mirrorvault-{:x}-{:x}",
            std::process::id(),
            BOUNDARY_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        if !bytes
            .windows(candidate.len())
            .any(|window| window == candidate.as_bytes())
        {
            break candidate;
        }
    };
    let encoded_name = encode_rfc5987_filename(name);
    let prefix = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; \
         filename=\"handoff\"; filename*=UTF-8''{encoded_name}\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    let suffix = format!("\r\n--{boundary}--\r\n");
    let mut body = Vec::with_capacity(prefix.len() + bytes.len() + suffix.len());
    body.extend_from_slice(prefix.as_bytes());
    body.extend_from_slice(bytes);
    body.extend_from_slice(suffix.as_bytes());
    let item_id = url::form_urlencoded::byte_serialize(item_id.as_bytes()).collect::<String>();
    let target = format!("/attachment?itemid={item_id}");
    let (status, response) = send_bw_serve_request(
        socket_path,
        "POST",
        &target,
        Some(&format!("multipart/form-data; boundary={boundary}")),
        &body,
    )?;
    if status != 200 {
        bail!("Bitwarden local API rejected an attachment upload (HTTP {status}).");
    }
    let result: Value = serde_json::from_slice(&response)
        .context("Bitwarden local API returned invalid attachment metadata")?;
    if result.get("success").and_then(Value::as_bool) != Some(true) {
        bail!("Bitwarden local API could not upload an attachment.");
    }
    result
        .pointer("/data/attachments")
        .and_then(Value::as_array)
        .and_then(|attachments| {
            attachments
                .iter()
                .find(|attachment| attachment.get("fileName").and_then(Value::as_str) == Some(name))
        })
        .and_then(|attachment| attachment.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .context("Bitwarden did not confirm the original attachment filename")
}

#[cfg(unix)]
impl Drop for BwServe {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct AttachmentUpload {
    item_id: String,
    name: String,
    bytes: Vec<u8>,
}

fn plan_preserved_uploads(
    entries: Vec<keepass::PreservedEntry>,
    imported: Vec<Value>,
    organization_id: Option<&str>,
) -> Result<(Vec<AttachmentUpload>, usize)> {
    let mut candidates: HashMap<String, Vec<Value>> = HashMap::new();
    for item in imported {
        if organization_id.is_none()
            && item
                .get("organizationId")
                .is_some_and(|value| !value.is_null())
        {
            continue;
        }
        let login = item.get("login").and_then(Value::as_object);
        let uri = login
            .and_then(|login| login.get("uris"))
            .and_then(Value::as_array)
            .and_then(|uris| uris.first())
            .and_then(|uri| uri.get("uri"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let key = keepass::item_match_key(
            item.get("name").and_then(Value::as_str).unwrap_or(""),
            login
                .and_then(|login| login.get("username"))
                .and_then(Value::as_str)
                .unwrap_or(""),
            uri,
        );
        candidates.entry(key).or_default().push(item);
    }

    let mut source_counts: HashMap<String, usize> = HashMap::new();
    for entry in &entries {
        if !entry.attachments.is_empty() || entry.history.is_some() {
            *source_counts
                .entry(keepass::item_match_key(
                    &entry.title,
                    &entry.username,
                    &entry.url,
                ))
                .or_default() += 1;
        }
    }

    let mut uploads = Vec::new();
    let mut skipped = 0usize;
    let mut sequence = 0usize;
    for entry in entries {
        if entry.attachments.is_empty() && entry.history.is_none() {
            continue;
        }
        let key = keepass::item_match_key(&entry.title, &entry.username, &entry.url);
        if source_counts.get(&key) != Some(&1) {
            bail!(
                "KeePass entries with preserved data have ambiguous Vaultwarden matches. No attachments were uploaded."
            );
        }
        let matches = candidates.get(&key).map(Vec::as_slice).unwrap_or_default();
        if matches.len() != 1 {
            bail!(
                "A KeePass entry with preserved data does not have exactly one Vaultwarden match. No attachments were uploaded."
            );
        }
        let item = &matches[0];
        let item_id = item
            .get("id")
            .and_then(Value::as_str)
            .context("matched Vaultwarden item has no id")?;
        let existing_names: std::collections::HashSet<String> = item
            .get("attachments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|attachment| attachment.get("fileName").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        let mut item_uploads = entry.attachments;
        if let Some(history) = entry.history {
            sequence += 1;
            item_uploads.push((format!("keepass-history-{sequence}.json"), history));
        }

        for (name, bytes) in item_uploads {
            validate_attachment_filename(&name)?;
            if attachment_name_exists(&name, &existing_names) {
                skipped += 1;
                continue;
            }
            uploads.push(AttachmentUpload {
                item_id: item_id.to_string(),
                name,
                bytes,
            });
        }
    }
    Ok((uploads, skipped))
}

fn attach_preserved_data(
    source: &SourceDatabase,
    url: &str,
    bw: &str,
    temp_dir: &Path,
    key_dir: &Path,
) -> Result<serde_json::Value> {
    let database =
        keepass::open_database(&source.path, &source.password, source.key_file.as_deref())?;
    refuse_passkeys(&database)?;
    let entries = keepass::collect_preserved_entries(&database)?;
    if !security::command_exists(bw) {
        bail!("Bitwarden CLI not found.");
    }
    if env::var_os("BW_SESSION").is_none() {
        bail!("Export BW_SESSION=\"$(bw unlock --raw)\" before attaching data.");
    }
    configure_bw_server(url, bw)?;
    let org_id = resolve_bw_org_id(
        source.organization_name.as_deref(),
        source.organization_id.as_deref(),
        bw,
    )?;

    let mut list_command = vec![
        bw.to_string(),
        "list".to_string(),
        "items".to_string(),
        "--raw".to_string(),
    ];
    if let Some(org_id) = org_id.as_deref() {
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
    let (uploads, skipped) = plan_preserved_uploads(entries, imported, org_id.as_deref())?;

    if uploads.is_empty() {
        return Ok(serde_json::json!({
            "uploaded": 0,
            "skipped": skipped,
            "organization_id": org_id
        }));
    }

    #[cfg(not(unix))]
    bail!("Forward attachment uploads require the Bitwarden CLI private Unix-socket API.");

    #[cfg(unix)]
    with_private_staging_dir(temp_dir, |run_dir| {
        let (identity, recipient) = &security::transfer_identities()?.vaultwarden;
        let mut prepared = Vec::with_capacity(uploads.len());
        for (index, upload) in uploads.iter().enumerate() {
            let encrypted = run_dir.join(format!("attachment-{index}.age"));
            security::write_secure_temp_artifact(&upload.bytes, &encrypted, recipient, key_dir)?;
            let plaintext = security::decrypt_verified_file(&encrypted, identity, key_dir)?;
            prepared.push((upload.item_id.as_str(), upload.name.as_str(), plaintext));
        }

        let server = BwServe::start(bw)?;
        for (item_id, name, bytes) in &prepared {
            server.upload_attachment(item_id, name, bytes)?;
        }
        drop(server);
        let sync = Command::new(bw)
            .arg("sync")
            .output()
            .context("could not run Bitwarden CLI sync after attachment uploads")?;
        if !sync.status.success() {
            bail!("Bitwarden CLI sync failed after attachment uploads.");
        }
        Ok(())
    })?;

    Ok(serde_json::json!({
        "uploaded": uploads.len(),
        "skipped": skipped,
        "organization_id": org_id
    }))
}

fn export_name(
    database: &BTreeMap<String, serde_json::Value>,
    globals: &BTreeMap<String, serde_json::Value>,
    fallback: &str,
) -> String {
    config::database_value(database, globals, "vaultwarden_organization_name")
        .or_else(|| config::database_value(database, globals, "vaultwarden_organization_id"))
        .or_else(|| config::database_value(database, globals, "vaultwarden_username"))
        .or_else(|| config::database_value(database, globals, "vaultwarden_email"))
        .unwrap_or_else(|| fallback.to_string())
}

fn backup_output_dir(cli: &Cli, globals: &BTreeMap<String, Value>) -> PathBuf {
    cli.output_dir
        .clone()
        .or_else(|| config::value(globals, "output_dir").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("exports"))
}

fn merge_attachment_metadata(
    vault_export: &mut serde_json::Value,
    live_items: &[serde_json::Value],
) -> Result<()> {
    let live_by_id: BTreeMap<String, &serde_json::Value> = live_items
        .iter()
        .filter_map(|item| {
            item.get("id")
                .and_then(|v| v.as_str())
                .map(|id| (id.to_string(), item))
        })
        .collect();
    for live in live_items {
        if let Some(attachments) = live.get("attachments") {
            let Some(list) = attachments.as_array() else {
                bail!(
                    "Attachment metadata retrieval failed: attachments metadata is not an array."
                );
            };
            if !list.is_empty() && live.get("id").and_then(|v| v.as_str()).is_none() {
                bail!(
                    "Attachment metadata retrieval failed: an attachment-bearing item has no identifier."
                );
            }
            for attachment in list {
                if attachment.get("id").and_then(|v| v.as_str()).is_none() {
                    bail!(
                        "Attachment metadata retrieval failed: attachment identifier is missing."
                    );
                }
                let filename = attachment
                    .get("fileName")
                    .and_then(|v| v.as_str())
                    .or_else(|| attachment.get("name").and_then(|v| v.as_str()));
                if filename.is_none() {
                    bail!("Attachment metadata retrieval failed: attachment filename is missing.");
                }
            }
        }
    }
    if let Some(items) = vault_export.get_mut("items").and_then(|v| v.as_array_mut()) {
        for item in items {
            let existing = item.get("attachments");
            if let Some(existing) = existing {
                let Some(list) = existing.as_array() else {
                    bail!(
                        "Attachment metadata retrieval failed: exported attachment metadata is not an array."
                    );
                };
                if !list.is_empty() && item.get("id").and_then(|v| v.as_str()).is_none() {
                    bail!(
                        "Attachment metadata retrieval failed: an attachment-bearing exported item has no identifier."
                    );
                }
            }
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                if let Some(live) = live_by_id.get(id)
                    && let Some(attachments) = live.get("attachments")
                {
                    item.as_object_mut()
                        .unwrap()
                        .insert("attachments".to_string(), attachments.clone());
                } else if existing
                    .and_then(|v| v.as_array())
                    .is_some_and(|list| !list.is_empty())
                {
                    bail!(
                        "Attachment metadata retrieval failed: attachment metadata is unavailable for an exported item."
                    );
                }
            }
        }
    }
    Ok(())
}

fn publish_backup(source: &Path, destination: &Path, overwrite: bool) -> Result<()> {
    let source = security::validate_existing_file(source)?;
    let destination = security::prepare_write_path(destination)?;
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .context("could not create backup publication staging file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o600))
            .context("could not restrict backup publication staging file")?;
    }
    let mut source_file = std::fs::File::open(source).context("could not open completed backup")?;
    std::io::copy(&mut source_file, staged.as_file_mut())
        .context("could not stage completed backup")?;
    staged
        .as_file_mut()
        .sync_all()
        .context("could not sync completed backup")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o600))
            .context("could not restrict completed backup")?;
    }

    if overwrite {
        staged
            .persist(&destination)
            .map_err(|error| error.error)
            .with_context(|| format!("could not publish {}", destination.display()))?;
    } else {
        match staged.persist_noclobber(&destination) {
            Ok(_) => {}
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                bail!(
                    "{} already exists. Pass --overwrite-backup to replace it.",
                    destination.display()
                );
            }
            Err(error) => {
                return Err(error.error)
                    .with_context(|| format!("could not publish {}", destination.display()));
            }
        }
    }
    Ok(())
}

fn reverse_backup(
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
        bail!(
            "Bitwarden CLI not found. Install it, configure the Vaultwarden server, unlock it, then rerun."
        );
    }
    if env::var_os("BW_SESSION").is_none() {
        bail!("Export BW_SESSION=\"$(bw unlock --raw)\" before running a Vaultwarden backup.");
    }
    if let Some(url) = vault_url {
        configure_bw_server(url, bw)?;
    }
    let status = Command::new(bw)
        .arg("status")
        .output()
        .context("could not run Bitwarden CLI status")?;
    if !status.status.success() {
        bail!("Bitwarden CLI is not ready. Configure and unlock it before retrying.");
    }
    let status_text = String::from_utf8_lossy(&status.stdout);
    verify_bw_status_for_server(&status_text, vault_url)?;

    let now = chrono::Utc::now();
    let timestamp = format!(
        "{}-{:09}",
        now.format("%Y%m%d-%H%M%S"),
        now.timestamp_subsec_nanos()
    );
    with_private_staging_dir(temp_dir, |run_dir| {
        let resolved_org_id = resolve_bw_org_id(organization_name, organization_id, bw)?;
        let (identity, recipient) = &security::transfer_identities()?.keepass;
        let export_path = run_dir.join("vaultwarden-export.json.age");
        let mut export_command = vec![
            bw.to_string(),
            "--raw".to_string(),
            "export".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ];
        if let Some(org_id) = resolved_org_id.as_deref() {
            export_command.push("--organizationid".to_string());
            export_command.push(org_id.to_string());
        }
        let export_output = Command::new(&export_command[0])
            .args(&export_command[1..])
            .output()?;
        if !export_output.status.success() {
            bail!("Vaultwarden export failed.");
        }
        security::write_secure_temp_artifact(
            &export_output.stdout,
            &export_path,
            recipient,
            key_dir,
        )?;
        let mut vault_export: serde_json::Value = serde_json::from_slice(
            &security::decrypt_verified_file(&export_path, identity, key_dir)?,
        )?;
        keepass::validate_vaultwarden_export(&vault_export)
            .context("Vaultwarden export validation failed")?;

        let mut list_command = vec![
            bw.to_string(),
            "list".to_string(),
            "items".to_string(),
            "--raw".to_string(),
        ];
        if let Some(org_id) = resolved_org_id.as_deref() {
            list_command.push("--organizationid".to_string());
            list_command.push(org_id.to_string());
        }
        let listed = Command::new(&list_command[0])
            .args(&list_command[1..])
            .output()?;
        if !listed.status.success() {
            bail!("Attachment metadata retrieval failed: `bw list items` returned an error.");
        }
        let live_items = serde_json::from_slice::<Vec<serde_json::Value>>(&listed.stdout).context(
            "Attachment metadata retrieval failed: `bw list items` returned malformed JSON.",
        )?;
        merge_attachment_metadata(&mut vault_export, &live_items)?;
        if resolved_org_id.is_none() {
            if let Some(items) = vault_export.get_mut("items").and_then(|v| v.as_array_mut()) {
                items.retain(|item| {
                    item.get("organizationId")
                        .and_then(|v| v.as_str())
                        .is_none()
                });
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
                        let attachment_id = attachment
                            .get("id")
                            .and_then(|v| v.as_str())
                            .filter(|id| !id.is_empty())
                            .context("Attachment metadata is missing: attachment identifier is unavailable.")?;
                        if item_id.is_empty() {
                            bail!(
                                "Attachment metadata is missing: item identifier is unavailable."
                            );
                        }
                        validate_bw_identifier(attachment_id, "attachment")?;
                        validate_bw_identifier(item_id, "item")?;
                        let mut command = vec![
                            bw.to_string(),
                            "get".to_string(),
                            "attachment".to_string(),
                            attachment_id.to_string(),
                            "--itemid".to_string(),
                            item_id.to_string(),
                            "--raw".to_string(),
                        ];
                        if let Some(org_id) = resolved_org_id.as_deref() {
                            command.push("--organizationid".to_string());
                            command.push(org_id.to_string());
                        }
                        let downloaded = Command::new(&command[0]).args(&command[1..]).output()?;
                        if !downloaded.status.success() {
                            bail!("Vaultwarden attachment download failed.");
                        }
                        let attachment_dir = tempfile::Builder::new()
                            .prefix(".attachment-")
                            .tempdir_in(run_dir)
                            .context("could not create encrypted attachment staging directory")?;
                        let staged = attachment_dir.path().join("data.age");
                        security::write_secure_temp_artifact(
                            &downloaded.stdout,
                            &staged,
                            recipient,
                            key_dir,
                        )?;
                        let plaintext =
                            security::decrypt_verified_file(&staged, identity, key_dir)?;
                        let filename = attachment
                            .get("fileName")
                            .and_then(|v| v.as_str())
                            .or_else(|| attachment.get("name").and_then(|v| v.as_str()))
                            .filter(|name| !name.is_empty())
                            .context("Attachment metadata is missing: attachment filename is unavailable.")?;
                        attachment_data
                            .insert(attachment_id.to_string(), (filename.to_string(), plaintext));
                    }
                }
            }
        }

        let temp_backup = run_dir.join("backup.kdbx");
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
        publish_backup(&temp_backup, &final_backup, overwrite)?;
        let mut json = serde_json::to_value(&result)?;
        json.as_object_mut().unwrap().insert(
            "planned_backup".to_string(),
            serde_json::json!(final_backup.to_string_lossy()),
        );
        Ok(json)
    })
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if cli.generate_age_identity {
        let (identity, _) = security::generate_age_identity()?;
        println!("{identity}");
        return Ok(());
    }
    if cli.encrypt_config {
        use std::io::Read;
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data)?;
        let identity = security::config_age_identity(!cli.config_file.try_exists()?)?;
        return config::save_config(&cli.config_file, &data, &identity);
    }
    if cli.bw_attachments && cli.dry_run {
        bail!("--bw-attachments cannot be combined with --dry-run.");
    }
    if cli.bw_cli && cli.dry_run {
        bail!("--bw-cli cannot be combined with --dry-run.");
    }
    if cli.bw_attachments && cli.bw_cli {
        bail!("--bw-attachments and --bw-cli are separate workflows; run them separately.");
    }
    let config = if cli.config_file == Path::new("-") {
        config::load_config_from_stdin()?
    } else {
        config::load_config(&cli.config_file)?
    };
    let globals = &config.global;
    let databases = config::configured_databases(&config);
    let mode = Mode::resolve(config::value(globals, "mode").as_deref(), &cli)?;
    let vault_url = cli
        .vault_url
        .clone()
        .or_else(|| config::value(globals, "vaultwarden_url"));
    let api_key = config::value(globals, "vaultwarden_api_key");
    let bw = config::value(globals, "bw_cli").unwrap_or_else(|| "bw".to_string());
    let temp_dir = config::value(globals, "temp_dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("temp"));
    let key_dir = config::value(globals, "key_dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("keys"));
    let report_mode = match mode {
        Mode::KeepassToVaultwarden if cli.bw_attachments => "keepass_to_vaultwarden_attachments",
        Mode::KeepassToVaultwarden if cli.bw_cli => "keepass_to_vaultwarden_import",
        Mode::KeepassToVaultwarden => "keepass_to_vaultwarden",
        Mode::VaultwardenToKeepass => "vaultwarden_to_keepass",
    };
    let database_count = if databases.is_empty() {
        1
    } else {
        databases.len()
    };
    report::run_started(report_mode, cli.dry_run, database_count);
    if mode == Mode::VaultwardenToKeepass {
        let output_dir = backup_output_dir(&cli, globals);
        let mut entries = databases.clone();
        if entries.is_empty() {
            entries.push(BTreeMap::new());
        }
        let mut results = Vec::new();
        for (index, database) in entries.iter().enumerate() {
            let label = format!(
                "{}",
                config::database_value(database, globals, "vaultwarden_organization_name")
                    .or_else(|| config::database_value(database, globals, "vaultwarden_username"))
                    .or_else(|| config::database_value(database, globals, "vaultwarden_email"))
                    .unwrap_or_else(|| (index + 1).to_string())
            );
            let export_name = export_name(database, globals, &label);
            let password =
                config::database_value(database, globals, "keepass_password").unwrap_or_default();
            if password.is_empty() {
                bail!(
                    "Set keepass_password for database {} in encrypted configuration.",
                    label
                );
            }
            let configured_backup = cli
                .backup_db
                .clone()
                .or_else(|| {
                    config::database_value(database, globals, "keepass_backup_path")
                        .map(PathBuf::from)
                })
                .unwrap_or_else(|| {
                    output_dir.join(format!("{}.kdbx", keepass::slugify(&export_name)))
                });
            let key_file = cli.key_file.clone().or_else(|| {
                config::database_value(database, globals, "keepass_key_file").map(PathBuf::from)
            });
            let organization_name = cli.org_name.clone().or_else(|| {
                config::database_value(database, globals, "vaultwarden_organization_name")
            });
            let organization_id = cli.org_id.clone().or_else(|| {
                config::database_value(database, globals, "vaultwarden_organization_id")
            });
            let mut result = reverse_backup(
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
            result
                .as_object_mut()
                .unwrap()
                .insert("database_config".to_string(), serde_json::json!(label));
            result.as_object_mut().unwrap().insert(
                "vaultwarden_export_name".to_string(),
                serde_json::json!(export_name),
            );
            results.push(result);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"databases": results}))?
        );
        report::run_completed(report_mode, cli.dry_run, results.len());
        return Ok(());
    }
    if cli.backup_db.is_some() || cli.overwrite_backup {
        bail!("--backup-db and --overwrite-backup require --vaultwarden-to-keepass.");
    }
    if cli.output_dir.is_some() {
        bail!("--output-dir applies only to Vaultwarden-to-KeePass backups.");
    }
    if databases.is_empty() && cli.db.is_none() && cli.db_dir.is_none() {
        bail!(
            "Define keepass_databases in config.json, or pass --db/--db-dir for a single database."
        );
    }
    let sources = source_databases(&cli, &databases, globals)?;
    if sources.is_empty() {
        bail!("No .kdbx files found in the configured KeePass paths.");
    }

    if cli.bw_attachments {
        validate_source_cardinality(&sources, "--bw-attachments")?;
        let url = vault_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .context("vaultwarden_url is required for --bw-attachments operations.")?;
        let mut results = Vec::new();
        for source in &sources {
            let result = attach_preserved_data(source, url, &bw, &temp_dir, &key_dir)?;
            results.push(serde_json::json!({
                "database": source.path.file_stem().unwrap_or_default().to_string_lossy(),
                "uploaded": result["uploaded"],
                "skipped": result["skipped"],
                "organization_id": result["organization_id"]
            }));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"databases":results}))?
        );
        report::run_completed(report_mode, cli.dry_run, results.len());
        return Ok(());
    }

    if cli.bw_cli {
        validate_source_cardinality(&sources, "--bw-cli")?;
        let url = vault_url
            .as_deref()
            .filter(|url| !url.is_empty())
            .context("vaultwarden_url is required for --bw-cli operations.")?;
        let mut results = Vec::new();
        for source in sources {
            let org_id = import_with_bw(&source, url, &bw, &temp_dir, &key_dir)?;
            results.push(serde_json::json!({
                "database": source.path.file_stem().unwrap_or_default().to_string_lossy(),
                "imported": true,
                "organization_id": org_id
            }));
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"databases":results}))?
        );
        report::run_completed(report_mode, cli.dry_run, results.len());
        return Ok(());
    }

    if !cli.dry_run && (vault_url.is_some() || api_key.is_some()) {
        bail!(
            "Direct Vaultwarden API imports are disabled. Use --bw-cli for a supported live import or --dry-run for a report."
        );
    }

    let mut report = Vec::new();
    for source in sources {
        let summary = keepass::summarize_database(
            &source.path,
            &source.password,
            source.key_file.as_deref(),
        )?;
        report.push(summary);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({"databases":report}))?
    );
    report::run_completed(report_mode, cli.dry_run, report.len());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        report::run_failed();
        eprintln!("Error: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::keepass::db::fields;

    #[test]
    #[cfg(unix)]
    fn published_reverse_backup_is_owner_only_and_atomic() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged.kdbx");
        let final_backup = dir.path().join("final.kdbx");
        let mut file = std::fs::File::create(&staged).unwrap();
        file.write_all(b"synthetic backup").unwrap();
        file.flush().unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644)).unwrap();

        publish_backup(&staged, &final_backup, false).unwrap();

        assert_eq!(std::fs::read(&final_backup).unwrap(), b"synthetic backup");
        assert_eq!(
            std::fs::metadata(&final_backup)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let error = publish_backup(&staged, &final_backup, false).unwrap_err();
        assert!(error.to_string().contains("already exists"));
    }

    #[cfg(unix)]
    fn receive_request(stream: &mut std::os::unix::net::UnixStream) -> Vec<u8> {
        use std::io::Read;

        let mut request = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let count = stream.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..count]);
            let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Content-Length: ")
                        .and_then(|value| value.parse::<usize>().ok())
                })
                .unwrap();
            if request.len() >= header_end + 4 + content_length {
                break;
            }
        }
        request
    }

    fn default_cli() -> Cli {
        Cli::try_parse_from(["mirrorvault"]).unwrap()
    }

    #[test]
    fn reverse_backup_rejects_missing_attachment_metadata() {
        let mut export = serde_json::json!({
            "items": [{
                "id": "item-1",
                "attachments": [{"fileName": "fixture.txt"}]
            }]
        });
        let live = vec![serde_json::json!({
            "id": "item-1",
            "attachments": [{"fileName": "fixture.txt"}]
        })];
        let error = merge_attachment_metadata(&mut export, &live).unwrap_err();
        assert!(error.to_string().contains("attachment identifier"));

        let live = vec![serde_json::json!({
            "id": "item-1",
            "attachments": [{"id": "attachment-1"}]
        })];
        let error = merge_attachment_metadata(&mut export, &live).unwrap_err();
        assert!(error.to_string().contains("filename"));
    }

    #[test]
    fn attachment_duplicate_detection_preserves_names_and_skips_uploaded_names() {
        let existing = std::collections::HashSet::from([
            "Archive Notes 2026.txt".to_string(),
            "Résumé_日本語.pdf".to_string(),
        ]);
        assert!(attachment_name_exists("Archive Notes 2026.txt", &existing));
        assert!(attachment_name_exists("Résumé_日本語.pdf", &existing));

        let mut uploaded = existing.clone();
        assert!(!attachment_name_exists("new.bin", &uploaded));
        uploaded.insert("new.bin".to_string());
        assert!(attachment_name_exists("new.bin", &uploaded));
    }

    #[test]
    fn preserved_upload_planning_requires_one_exact_item_and_skips_existing_names() {
        let entry = || keepass::PreservedEntry {
            title: "Synthetic login".into(),
            username: "synthetic-user".into(),
            url: "https://example.test".into(),
            attachments: vec![("fixture.txt".into(), b"synthetic attachment".to_vec())],
            history: Some(b"{\"schema_version\":1}".to_vec()),
        };
        let item = serde_json::json!({
            "id": "item-1",
            "name": "Synthetic login",
            "login": {
                "username": "synthetic-user",
                "uris": [{"uri":"https://example.test"}]
            }
        });

        let (uploads, skipped) =
            plan_preserved_uploads(vec![entry()], vec![item.clone()], None).unwrap();
        assert_eq!(uploads.len(), 2);
        assert_eq!(uploads[0].item_id, "item-1");
        assert_eq!(uploads[0].name, "fixture.txt");
        assert_eq!(uploads[0].bytes, b"synthetic attachment");
        assert_eq!(uploads[1].name, "keepass-history-1.json");
        assert_eq!(skipped, 0);

        let mut existing = item.clone();
        existing["attachments"] = serde_json::json!([{"fileName":"fixture.txt"}]);
        let (uploads, skipped) =
            plan_preserved_uploads(vec![entry()], vec![existing], None).unwrap();
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].name, "keepass-history-1.json");
        assert_eq!(skipped, 1);

        assert!(
            plan_preserved_uploads(vec![entry()], Vec::new(), None)
                .unwrap_err()
                .to_string()
                .contains("does not have exactly one")
        );
        assert!(
            plan_preserved_uploads(vec![entry()], vec![item.clone(), item], None)
                .unwrap_err()
                .to_string()
                .contains("does not have exactly one")
        );
    }

    #[cfg(unix)]
    #[test]
    fn attachment_upload_preserves_unicode_filename_without_putting_it_in_a_path() {
        use std::io::Write;
        use std::os::unix::net::UnixListener;

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("socket");
        let listener = UnixListener::bind(&socket).unwrap();
        let name = "Résumé_日本語.txt";
        let content = b"synthetic binary\0attachment";
        let response_name = name.to_string();
        let expected_content = content.to_vec();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = receive_request(&mut stream);
            let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let headers = String::from_utf8_lossy(&request[..header_end]);
            assert!(headers.starts_with("POST /attachment?itemid=item-1 "));
            let body = &request[header_end + 4..];
            assert!(
                body.windows(
                    b"filename*=UTF-8''R%C3%A9sum%C3%A9_%E6%97%A5%E6%9C%AC%E8%AA%9E.txt".len()
                )
                .any(|w| w == b"filename*=UTF-8''R%C3%A9sum%C3%A9_%E6%97%A5%E6%9C%AC%E8%AA%9E.txt")
            );
            assert!(
                body.windows(expected_content.len())
                    .any(|w| w == expected_content)
            );
            let body = serde_json::json!({
                "success": true,
                "data": {"attachments": [{
                    "id": "synthetic-attachment-id",
                    "fileName": response_name
                }]}
            })
            .to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });

        assert!(!socket.to_string_lossy().contains(name));
        let attachment_id =
            upload_attachment_to_bw_serve(&socket, "item-1", name, content).unwrap();
        assert_eq!(attachment_id, "synthetic-attachment-id");
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn attachment_upload_rejects_unconfirmed_metadata_and_unsafe_names() {
        use std::io::Write;
        use std::os::unix::net::UnixListener;

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("socket");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _request = receive_request(&mut stream);
            let body = r#"{"success":false}"#;
            write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });

        let error =
            upload_attachment_to_bw_serve(&socket, "item-1", "fixture.txt", b"synthetic data")
                .unwrap_err();
        assert!(error.to_string().contains("HTTP 400"));
        assert!(validate_attachment_filename("bad\nname").is_err());
        server.join().unwrap();
    }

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
        assert!(
            verify_bw_status_for_server(
                r#"{"status":"locked","serverUrl":"https://vault.example.test"}"#,
                None
            )
            .is_err()
        );
        assert!(
            verify_bw_status_for_server(
                r#"{"status":"unlocked","serverUrl":"https://vault.example.test"}"#,
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn accepts_legacy_mode_aliases_and_cli_override() {
        let cli = default_cli();
        assert_eq!(
            Mode::resolve(Some("keepass-to-bw"), &cli).unwrap(),
            Mode::KeepassToVaultwarden
        );
        assert_eq!(
            Mode::resolve(Some("bw_to_keepass"), &cli).unwrap(),
            Mode::VaultwardenToKeepass
        );

        let mut cli = default_cli();
        cli.vaultwarden_to_keepass = true;
        assert_eq!(
            Mode::resolve(Some("keepass_to_vaultwarden"), &cli).unwrap(),
            Mode::VaultwardenToKeepass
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
    fn concurrent_backup_publication_has_one_winner_without_overwrite() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("completed.kdbx");
        let destination = root.path().join("published.kdbx");
        std::fs::write(&source, b"synthetic backup").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let source = source.clone();
            let destination = destination.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                publish_backup(&source, &destination, false)
            }));
        }

        let mut successes = 0;
        for handle in handles {
            if handle.join().unwrap().is_ok() {
                successes += 1;
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(std::fs::read(&destination).unwrap(), b"synthetic backup");
    }

    #[test]
    fn backup_publication_preserves_existing_file_or_replaces_it_when_requested() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("completed.kdbx");
        let destination = root.path().join("published.kdbx");
        std::fs::write(&source, b"new backup").unwrap();
        std::fs::write(&destination, b"existing backup").unwrap();

        let error = publish_backup(&source, &destination, false).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing backup");

        publish_backup(&source, &destination, true).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"new backup");
    }

    #[test]
    fn keepass_xml_is_encrypted_in_staging_and_streamed_without_plaintext_files() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let bw = root.path().join("mock-bw");
        std::fs::write(
            &bw,
            r#"#!/bin/sh
set -eu
if [ "$1" = sync ]; then exit 0; fi
[ "$1" = import ] && [ "$2" = keepass2xml ] || exit 2
fifo=$3
run_dir=$(dirname "$(dirname "$fifo")")
test -f "$run_dir/keepass.xml.age"
test -f "$run_dir/keepass.xml.age.sig"
test ! -e "$run_dir/keepass.xml"
xml=$(cat "$fifo")
case "$xml" in
  *'<Key>Title</Key><Value>Synthetic &amp; title</Value>'*) exit 0 ;;
  *) exit 3 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&bw, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut database = Database::new();
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Synthetic & title");
            entry.set_protected(fields::PASSWORD, "synthetic-secret");
        });
        let xml = keepass::bitwarden_keepass_xml(&database).unwrap();
        let temp_dir = root.path().join("temp");
        let key_dir = root.path().join("keys");

        import_keepass_xml_with_bw(&xml, bw.to_str().unwrap(), None, &temp_dir, &key_dir).unwrap();

        assert_eq!(std::fs::read_dir(temp_dir).unwrap().count(), 0);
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

        let source = SourceDatabase {
            config_index: 0,
            path: database_path,
            password: String::new(),
            key_file: None,
            organization_name: None,
            organization_id: None,
        };
        let error = import_with_bw(
            &source,
            "http://invalid.example.test",
            "missing-bw-cli",
            &staging_path,
            &root.path().join("keys"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("could not open"));
        assert!(!staging_path.exists());
    }

    #[test]
    fn rejects_invalid_and_incompatible_modes() {
        let cli = default_cli();
        assert!(Mode::resolve(Some("unknown"), &cli).is_err());

        let mut cli = default_cli();
        cli.bw_cli = true;
        assert!(Mode::resolve(Some("vaultwarden_to_keepass"), &cli).is_err());
    }

    #[test]
    fn backup_output_directory_obeys_cli_and_config_precedence() {
        let mut cli = default_cli();
        let mut globals = BTreeMap::new();
        assert_eq!(backup_output_dir(&cli, &globals), PathBuf::from("exports"));
        globals.insert("output_dir".into(), serde_json::json!("configured"));
        assert_eq!(
            backup_output_dir(&cli, &globals),
            PathBuf::from("configured")
        );
        cli.output_dir = Some(PathBuf::from("exports"));
        assert_eq!(backup_output_dir(&cli, &globals), PathBuf::from("exports"));
    }

    #[test]
    fn resolves_organization_by_name_or_id() {
        let organizations = vec![serde_json::json!({"id":"org-123","name":"Example Org"})];
        assert_eq!(
            find_bw_org_id("Example Org", &organizations).as_deref(),
            Some("org-123")
        );
        assert_eq!(
            find_bw_org_id("org-123", &organizations).as_deref(),
            Some("org-123")
        );
        assert!(find_bw_org_id("Missing Org", &organizations).is_none());
    }

    #[test]
    fn organization_identifiers_reject_option_and_placeholder_injection() {
        for id in ["--help", "{fifo}", "org id", "org\nid", ""] {
            assert!(validate_bw_identifier(id, "organization").is_err());
        }
        for id in ["org-123", "A_b-9", "8ff0aa10-1234-5678-abcd-123456789abc"] {
            assert!(validate_bw_identifier(id, "organization").is_ok());
        }
        assert!(resolve_bw_org_id(None, Some("--help"), "unused").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn resolved_organization_id_is_validated_before_use() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let bw = directory.path().join("mock-bw");
        std::fs::write(
            &bw,
            "#!/bin/sh\nprintf '%s' '[{\"name\":\"Example\",\"id\":\"--help\"}]'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bw, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = resolve_bw_org_id(Some("Example"), None, bw.to_str().unwrap()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Invalid Vaultwarden organization")
        );
    }

    #[test]
    fn resolves_each_database_paths_and_credentials_with_nonsecret_cli_precedence() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.kdbx");
        let second = directory.path().join("second.kdbx");
        std::fs::write(&first, []).unwrap();
        std::fs::write(&second, []).unwrap();

        let databases: Vec<BTreeMap<String, Value>> = serde_json::from_value(serde_json::json!([
            {
                "keepass_paths": [first, second],
                "keepass_password": "first-password",
                "vaultwarden_organization_name": "First Org"
            },
            {
                "keepass_path": first,
                "keepass_password": "second-password",
                "vaultwarden_organization_id": "org-id"
            }
        ]))
        .unwrap();
        let globals = BTreeMap::from([(
            "keepass_key_file".to_string(),
            Value::String("global.key".to_string()),
        )]);
        let cli = default_cli();
        let sources = source_databases(&cli, &databases, &globals).unwrap();
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].password, "first-password");
        assert_eq!(sources[1].password, "first-password");
        assert_eq!(sources[2].password, "second-password");
        assert_eq!(
            sources[0].key_file.as_deref(),
            Some(Path::new("global.key"))
        );
        assert_eq!(sources[0].organization_name.as_deref(), Some("First Org"));
        assert_eq!(sources[2].organization_id.as_deref(), Some("org-id"));

        let mut cli = default_cli();
        cli.key_file = Some(PathBuf::from("cli.key"));
        cli.org_name = Some("CLI Org".to_string());
        let overridden = source_databases(&cli, &databases, &globals).unwrap();
        assert_eq!(overridden[0].password, "first-password");
        assert_eq!(overridden[2].password, "second-password");
        assert!(
            overridden
                .iter()
                .all(|source| source.key_file.as_deref() == Some(Path::new("cli.key")))
        );
        assert!(
            overridden
                .iter()
                .all(|source| source.organization_name.as_deref() == Some("CLI Org"))
        );
        assert!(
            overridden
                .iter()
                .all(|source| source.organization_id.is_none())
        );
        assert!(validate_source_cardinality(&sources, "--bw-cli").is_err());
        assert!(validate_source_cardinality(&[sources[0].to_owned()], "--bw-cli").is_ok());

        let mut cli = default_cli();
        cli.db = Some(second.clone());
        cli.org_id = Some("cli-org-id".to_string());
        let cli_overrides = source_databases(&cli, &databases, &globals).unwrap();
        assert!(cli_overrides.iter().all(|source| source.path == second));
        assert!(
            cli_overrides
                .iter()
                .all(|source| source.organization_id.as_deref() == Some("cli-org-id"))
        );

        assert!(source_databases(&default_cli(), &[BTreeMap::new()], &globals).is_err());
    }
}
