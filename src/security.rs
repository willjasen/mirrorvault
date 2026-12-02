use anyhow::{Context, Result, bail};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub fn validate_vaultwarden_url(url: &str) -> Result<()> {
    let parsed = url::Url::parse(url).context("vaultwarden_url must be a valid HTTPS URL")?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        bail!("vaultwarden_url must be a valid HTTPS URL.");
    }
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("could not create HTTPS client")?;
    client
        .get(parsed)
        .send()
        .context("Could not securely connect to vaultwarden_url")?;
    Ok(())
}

pub fn normalized_server_url(url: &str) -> Result<String> {
    let parsed = url::Url::parse(url)?;
    let mut normalized = format!(
        "{}://{}",
        parsed.scheme().to_ascii_lowercase(),
        parsed.host_str().unwrap_or_default().to_ascii_lowercase()
    );
    if let Some(port) = parsed.port() {
        if !((parsed.scheme() == "https" && port == 443)
            || (parsed.scheme() == "http" && port == 80))
        {
            normalized.push(':');
            normalized.push_str(&port.to_string());
        }
    }
    normalized.push_str(parsed.path().trim_end_matches('/'));
    Ok(normalized)
}

pub fn generate_age_identity() -> Result<(String, String)> {
    if !command_exists("age") || !command_exists("age-keygen") {
        bail!("age and age-keygen are required for encrypted temp staging.");
    }
    let identity = Command::new("age-keygen")
        .arg("-pq")
        .output()
        .context("failed to generate age identity")?;
    if !identity.status.success() {
        bail!(
            "age-keygen must support post-quantum identities via `age-keygen -pq`. Install or upgrade age."
        );
    }
    let identity_text = String::from_utf8(identity.stdout)?;
    let mut child = Command::new("age-keygen")
        .args(["-y", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to derive age recipient")?;
    write_child_stdin(
        &mut child,
        identity_text.as_bytes(),
        "failed to provide age identity",
    )?;
    let recipient = child.wait_with_output()?;
    if !recipient.status.success() {
        bail!("failed to derive age recipient");
    }
    Ok((
        identity_text,
        String::from_utf8(recipient.stdout)?.trim().to_string(),
    ))
}

pub fn write_child_stdin(child: &mut Child, input: &[u8], context: &str) -> Result<()> {
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(input),
        None => Err(io::Error::other("child stdin unavailable")),
    };
    if let Err(error) = write_result {
        let error = anyhow::Error::new(error).context(context.to_string());
        return match terminate_child(child) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(error).context(format!(
                "failed to stop child after stdin error: {cleanup_error}"
            )),
        };
    }
    Ok(())
}

fn terminate_child(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_none() {
        child
            .kill()
            .context("could not stop failed child process")?;
        child
            .wait()
            .context("could not reap failed child process")?;
    }
    Ok(())
}

pub fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
}

pub fn safe_handoff_name(name: &str) -> String {
    let normalized = name.replace('\\', "/");
    let basename = normalized.rsplit('/').next().unwrap_or("");
    let sanitized = basename.replace('\0', "");
    match sanitized.as_str() {
        "" | "." | ".." => "handoff".to_string(),
        _ => sanitized,
    }
}

pub fn run_with_fifo(
    command: &[String],
    data: &[u8],
    staging_dir: &Path,
    display_name: &str,
) -> Result<()> {
    run_with_fifo_timeout(
        command,
        data,
        staging_dir,
        display_name,
        Duration::from_secs(30),
    )
}

#[cfg(unix)]
fn write_to_fifo(child: &mut Child, fifo: &Path, data: &[u8], timeout: Duration) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let deadline = Instant::now() + timeout;
    let mut handle = loop {
        if let Some(status) = child.try_wait()? {
            bail!("secure FIFO command exited ({status}) before opening the named pipe");
        }
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fifo)
        {
            Ok(handle) => break handle,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                if Instant::now() >= deadline {
                    bail!("secure FIFO command did not open the named pipe before timeout");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error).context("could not open secure FIFO for writing"),
        }
    };

    let mut written = 0;
    let mut last_progress = Instant::now();
    while written < data.len() {
        if let Some(status) = child.try_wait()? {
            bail!("secure FIFO command exited ({status}) before consuming the complete handoff");
        }
        match handle.write(&data[written..]) {
            Ok(0) => bail!("secure FIFO writer could not make progress"),
            Ok(count) => {
                written += count;
                last_progress = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if last_progress.elapsed() >= timeout {
                    bail!("secure FIFO consumer stopped accepting the handoff");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error).context("secure FIFO writer failed"),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_secure_handoff_fifo(
    staging_dir: &Path,
    display_name: &str,
) -> Result<(tempfile::TempDir, PathBuf)> {
    fs::create_dir_all(staging_dir)?;
    let handoff_dir = tempfile::Builder::new()
        .prefix(".handoff-")
        .tempdir_in(staging_dir)
        .context("could not create secure handoff directory")?;
    let handoff_path = handoff_dir.path();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(handoff_path, fs::Permissions::from_mode(0o700))?;
    let fifo = handoff_path.join(safe_handoff_name(display_name));
    let c_fifo = std::ffi::CString::new(fifo.to_string_lossy().as_bytes())?;
    if unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) } != 0 {
        bail!("could not create secure named pipe");
    }
    Ok((handoff_dir, fifo))
}

#[cfg(unix)]
fn run_with_fifo_timeout(
    command: &[String],
    data: &[u8],
    staging_dir: &Path,
    display_name: &str,
    timeout: Duration,
) -> Result<()> {
    if command.is_empty() {
        bail!("secure FIFO command cannot be empty");
    }
    let (_handoff_dir, fifo) = create_secure_handoff_fifo(staging_dir, display_name)?;

    let resolved: Vec<_> = command
        .iter()
        .map(|part| {
            if part == "{fifo}" {
                fifo.to_string_lossy().to_string()
            } else {
                part.clone()
            }
        })
        .collect();
    let mut child = Command::new(&resolved[0])
        .args(&resolved[1..])
        .spawn()
        .context("could not start secure FIFO command")?;
    if let Err(error) = write_to_fifo(&mut child, &fifo, data, timeout) {
        if let Err(cleanup_error) = terminate_child(&mut child) {
            return Err(error).context(format!(
                "failed to clean up secure FIFO command: {cleanup_error}"
            ));
        }
        return Err(error);
    }
    if !child
        .wait()
        .context("could not wait for secure FIFO command")?
        .success()
    {
        bail!("secure FIFO command failed");
    }
    Ok(())
}

#[cfg(not(unix))]
fn run_with_fifo_timeout(
    command: &[String],
    data: &[u8],
    staging_dir: &Path,
    display_name: &str,
    _timeout: Duration,
) -> Result<()> {
    let _ = (command, data, staging_dir, display_name);
    bail!("secure named-pipe handoffs are only supported on Unix")
}

fn ensure_signing_keys(key_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(key_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))?;
    }
    let private = key_dir.join("p256-signing-private.pem");
    let public = key_dir.join("p256-signing-public.pem");
    if !private.exists() {
        let status = Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
            ])
            .arg(&private)
            .status()?;
        if !status.success() {
            bail!("openssl key generation failed");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
    }
    if !public.exists() {
        let status = Command::new("openssl")
            .args(["ec", "-in"])
            .arg(&private)
            .arg("-pubout")
            .arg("-out")
            .arg(&public)
            .status()?;
        if !status.success() {
            bail!("openssl public key generation failed");
        }
    }
    Ok((private, public))
}

pub fn encrypt_bytes(data: &[u8], encrypted_path: &Path, recipient: &str) -> Result<()> {
    if let Some(parent) = encrypted_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut child = Command::new("age")
        .args(["--encrypt", "-r", recipient, "-o"])
        .arg(encrypted_path)
        .stdin(Stdio::piped())
        .spawn()?;
    write_child_stdin(&mut child, data, "failed to provide plaintext to age")?;
    if !child.wait()?.success() {
        bail!("age encryption failed");
    }
    Ok(())
}

fn decrypt_file(encrypted_path: &Path, identity: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("age")
        .args(["--decrypt", "-i", "-"])
        .arg(encrypted_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    write_child_stdin(
        &mut child,
        identity.as_bytes(),
        "failed to provide identity to age",
    )?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("age decryption failed");
    }
    Ok(output.stdout)
}

pub fn sign_file(path: &Path, key_dir: &Path) -> Result<()> {
    let (private, _) = ensure_signing_keys(key_dir)?;
    let signature: PathBuf = path.with_added_extension("sig");
    let status = Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(&private)
        .arg("-out")
        .arg(&signature)
        .arg(path)
        .status()?;
    if !status.success() {
        bail!("openssl signing failed");
    }
    Ok(())
}

pub fn verify_signature(path: &Path, key_dir: &Path) -> Result<()> {
    let (_, public) = ensure_signing_keys(key_dir)?;
    let signature: PathBuf = path.with_added_extension("sig");
    let output = Command::new("openssl")
        .args(["dgst", "-sha256", "-verify"])
        .arg(&public)
        .arg("-signature")
        .arg(&signature)
        .arg(path)
        .output()?;
    if !output.status.success() {
        bail!("openssl signature verification failed");
    }
    Ok(())
}

pub fn decrypt_verified_file(
    encrypted_path: &Path,
    identity: &str,
    key_dir: &Path,
) -> Result<Vec<u8>> {
    verify_signature(encrypted_path, key_dir)?;
    decrypt_file(encrypted_path, identity)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn handoff_name_blocks_path_traversal() {
        assert_eq!(safe_handoff_name("../../escaped.txt"), "escaped.txt");
        assert_eq!(safe_handoff_name("../"), "handoff");
    }

    #[test]
    fn handoff_name_preserves_spaces_and_unicode() {
        assert_eq!(
            safe_handoff_name("Archive Notes 2026.txt"),
            "Archive Notes 2026.txt"
        );
        assert_eq!(safe_handoff_name("Résumé_日本語.pdf"), "Résumé_日本語.pdf");
    }

    #[test]
    fn fifo_handoff_delivers_data_without_escaping_or_leaving_files() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        let command = vec![
            "sh".to_string(),
            "-c".to_string(),
            r#"test "$(basename "$1")" = escaped.txt && test "$(cat "$1")" = "$2""#.to_string(),
            "sh".to_string(),
            "{fifo}".to_string(),
            "synthetic-payload".to_string(),
        ];
        run_with_fifo(
            &command,
            b"synthetic-payload",
            &staging,
            "../../escaped.txt",
        )
        .unwrap();
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        assert!(!root.path().join("escaped.txt").exists());
    }

    #[test]
    fn rejects_insecure_urls() {
        for url in [
            "http://vault.example.test",
            "vault.example.test",
            "file:///tmp/vault",
        ] {
            assert!(validate_vaultwarden_url(url).is_err());
        }
    }

    #[test]
    fn fifo_command_failure_is_propagated_and_cleaned_up() {
        let staging = tempfile::tempdir().unwrap();
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exit 17".to_string(),
        ];

        assert!(run_with_fifo(&command, b"synthetic data", staging.path(), "sample.xml").is_err());
        assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    #[test]
    fn fifo_command_that_never_opens_pipe_times_out_and_is_stopped() {
        let staging = tempfile::tempdir().unwrap();
        let command = vec!["/bin/sleep".to_string(), "5".to_string()];
        let started = Instant::now();

        let result = run_with_fifo_timeout(
            &command,
            b"synthetic data",
            staging.path(),
            "sample.xml",
            Duration::from_millis(30),
        );

        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    #[test]
    fn fifo_handoff_uses_owner_only_permissions() {
        let staging = tempfile::tempdir().unwrap();
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "cat \"$1\" >/dev/null".to_string(),
            "sh".to_string(),
            "{fifo}".to_string(),
        ];

        run_with_fifo(&command, b"synthetic data", staging.path(), "sample.xml").unwrap();
        assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    #[test]
    fn fifo_and_handoff_directory_are_owner_only() {
        let staging = tempfile::tempdir().unwrap();
        let (handoff_dir, fifo) = create_secure_handoff_fifo(staging.path(), "sample.xml").unwrap();

        assert_eq!(
            fs::metadata(handoff_dir.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(fifo).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn fifo_consumer_exit_during_write_is_propagated_without_hanging() {
        let staging = tempfile::tempdir().unwrap();
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exec 3<\"$1\"; sleep 0.05".to_string(),
            "sh".to_string(),
            "{fifo}".to_string(),
        ];
        let data = vec![b'x'; 1024 * 1024];
        let started = Instant::now();

        assert!(run_with_fifo(&command, &data, staging.path(), "sample.xml").is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    #[test]
    fn fifo_consumer_that_stops_reading_times_out_and_is_stopped() {
        let staging = tempfile::tempdir().unwrap();
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exec 3<\"$1\"; exec sleep 5".to_string(),
            "sh".to_string(),
            "{fifo}".to_string(),
        ];
        let data = vec![b'x'; 1024 * 1024];
        let started = Instant::now();

        assert!(
            run_with_fifo_timeout(
                &command,
                &data,
                staging.path(),
                "sample.xml",
                Duration::from_millis(30)
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    #[test]
    fn modified_signed_artifact_is_rejected_before_decryption() {
        if !command_exists("openssl") {
            return;
        }
        let staging = tempfile::tempdir().unwrap();
        let key_dir = staging.path().join("keys");
        let artifact = staging.path().join("opaque.age");
        fs::write(&artifact, b"synthetic encrypted bytes").unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        fs::write(&artifact, b"modified encrypted bytes").unwrap();

        let error = decrypt_verified_file(&artifact, "synthetic identity", &key_dir).unwrap_err();
        assert!(error.to_string().contains("signature verification failed"));
        assert_eq!(
            fs::metadata(&key_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(key_dir.join("p256-signing-private.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
