use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, bail};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use p256::elliptic_curve::zeroize::Zeroizing;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey, LineEnding};
use rand_core::OsRng;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub fn validate_untrusted_path(path: &Path) -> Result<()> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!(
            "Unsafe path: parent directory traversal is not allowed: {}",
            path.display()
        );
    }
    Ok(())
}

pub fn validate_existing_file(path: &Path) -> Result<PathBuf> {
    validate_untrusted_path(path)?;
    let canonical =
        fs::canonicalize(path).with_context(|| format!("could not resolve {}", path.display()))?;
    if !canonical.is_file() {
        bail!("Expected a regular file: {}", path.display());
    }
    Ok(canonical)
}

pub fn validate_existing_directory(path: &Path) -> Result<PathBuf> {
    validate_untrusted_path(path)?;
    let canonical =
        fs::canonicalize(path).with_context(|| format!("could not resolve {}", path.display()))?;
    if !canonical.is_dir() {
        bail!("Expected a directory: {}", path.display());
    }
    Ok(canonical)
}

pub fn prepare_write_path(path: &Path) -> Result<PathBuf> {
    validate_untrusted_path(path)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
        let canonical_parent = fs::canonicalize(parent)
            .with_context(|| format!("could not resolve {}", parent.display()))?;
        if let Some(file_name) = path.file_name() {
            if fs::symlink_metadata(canonical_parent.join(file_name)).is_ok() {
                let metadata = fs::symlink_metadata(canonical_parent.join(file_name))?;
                if metadata.file_type().is_symlink() {
                    bail!("Refusing to write through symlink: {}", path.display());
                }
            }
            return Ok(canonical_parent.join(file_name));
        }
    }
    Ok(path.to_path_buf())
}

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
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    Ok((identity.to_string().expose_secret().to_string(), recipient))
}

pub fn age_recipient(identity: &str) -> Result<String> {
    Ok(parse_age_identity(identity)?.to_public().to_string())
}

fn parse_age_identity(identity: &str) -> Result<age::pq::Identity> {
    identity
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("AGE-SECRET-KEY-PQ-1"))
        .context("post-quantum age identity not found")?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid post-quantum age identity"))
}

pub fn config_age_identity(create: bool) -> Result<String> {
    if let Ok(identity) = std::env::var("MIRRORVAULT_CONFIG_IDENTITY") {
        age_recipient(&identity)?;
        return Ok(identity);
    }
    #[cfg(test)]
    {
        let _ = create;
        thread_local! {
            static IDENTITY: std::cell::OnceCell<String> = const { std::cell::OnceCell::new() };
        }
        IDENTITY.with(|stored| {
            if let Some(identity) = stored.get() {
                return Ok(identity.clone());
            }
            let (identity, _) = generate_age_identity()?;
            let _ = stored.set(identity.clone());
            Ok(identity)
        })
    }
    #[cfg(all(target_os = "macos", not(test)))]
    {
        use security_framework::os::macos::keychain::SecKeychain;
        use security_framework::passwords::get_generic_password;
        match get_generic_password("org.mirrorvault.age", "config") {
            Ok(bytes) => {
                let identity = String::from_utf8(bytes)?;
                age_recipient(&identity)?;
                Ok(identity)
            }
            Err(error) if error.code() == -25300 && create => {
                let (identity, _) = generate_age_identity()?;
                SecKeychain::default()
                    .context("could not open default macOS Keychain")?
                    .add_generic_password("org.mirrorvault.age", "config", identity.as_bytes())
                    .context("could not store config identity in macOS Keychain")?;
                Ok(identity)
            }
            Err(error) => Err(error).context("could not unlock config identity in macOS Keychain"),
        }
    }
    #[cfg(all(not(target_os = "macos"), not(test)))]
    {
        let _ = create;
        bail!("macOS Keychain is unavailable; supply MIRRORVAULT_CONFIG_IDENTITY in memory");
    }
}

pub struct TransferIdentities {
    pub keepass: (String, String),
    pub vaultwarden: (String, String),
}

impl TransferIdentities {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            keepass: generate_age_identity()?,
            vaultwarden: generate_age_identity()?,
        })
    }
}

pub fn transfer_identities() -> Result<&'static TransferIdentities> {
    static IDENTITIES: std::sync::OnceLock<TransferIdentities> = std::sync::OnceLock::new();
    if let Some(identities) = IDENTITIES.get() {
        return Ok(identities);
    }
    let identities = TransferIdentities::generate()?;
    let _ = IDENTITIES.set(identities);
    Ok(IDENTITIES.get().expect("transfer identities initialized"))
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
    let _ = name;
    "handoff".to_string()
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
    if command[0] == "{fifo}" || command[1..].iter().filter(|part| *part == "{fifo}").count() > 1 {
        bail!("secure FIFO command has an invalid handoff placeholder");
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

fn signing_keys(key_dir: &Path, create: bool) -> Result<(SigningKey, VerifyingKey)> {
    let private = key_dir.join("p256-signing-private.pem.age");
    let public = key_dir.join("p256-signing-public.pem.age");
    if key_dir.join("p256-signing-private.pem").exists()
        || key_dir.join("p256-signing-public.pem").exists()
    {
        bail!(
            "Legacy plaintext signing keys are forbidden; migrate them using an in-memory age pipe."
        );
    }
    let identity = config_age_identity(create && !private.try_exists()? && !public.try_exists()?)?;
    for path in [&private, &public] {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!("Signing keys must be regular encrypted files.");
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("could not inspect signing key"),
        }
    }
    if create && !private.try_exists()? && !public.try_exists()? {
        fs::create_dir_all(key_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))?;
        }
        let secret = p256::SecretKey::random(&mut OsRng);
        let private_pem = secret.to_sec1_pem(LineEnding::LF)?;
        let public_pem = secret.public_key().to_public_key_pem(LineEnding::LF)?;
        let recipient = age_recipient(&identity)?;
        encrypt_bytes(private_pem.as_bytes(), &private, &recipient)?;
        encrypt_bytes(public_pem.as_bytes(), &public, &recipient)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600))
            .context("could not secure signing private key")?;
    }
    let private_pem = Zeroizing::new(String::from_utf8(decrypt_file(&private, &identity)?)?);
    let secret = if private_pem.starts_with("-----BEGIN EC PRIVATE KEY-----") {
        p256::SecretKey::from_sec1_pem(&private_pem).context("invalid P-256 signing private key")?
    } else {
        p256::SecretKey::from_pkcs8_pem(&private_pem)
            .context("invalid P-256 signing private key")?
    };
    let public_pem = String::from_utf8(decrypt_file(&public, &identity)?)?;
    let public = p256::PublicKey::from_public_key_pem(&public_pem)
        .context("invalid P-256 signing public key")?;
    if secret.public_key() != public {
        bail!("signing private and public keys do not match");
    }
    Ok((SigningKey::from(secret), VerifyingKey::from(public)))
}

fn encrypt_ciphertext(data: &[u8], recipient: &str) -> Result<Vec<u8>> {
    let recipient: age::pq::Recipient = recipient
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid post-quantum age recipient"))?;
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .context("age encryption setup failed")?;
    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .context("age encryption failed")?;
    writer.write_all(data).context("age encryption failed")?;
    writer.finish().context("age encryption failed")?;
    Ok(ciphertext)
}

fn commit_ciphertext(ciphertext: &[u8], encrypted_path: &Path) -> Result<()> {
    let encrypted_path = prepare_write_path(encrypted_path)?;
    if let Some(parent) = encrypted_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = encrypted_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    staging
        .write_all(ciphertext)
        .context("could not write age ciphertext")?;
    staging.as_file_mut().sync_all()?;
    staging
        .persist(encrypted_path)
        .context("could not commit age ciphertext")?;
    Ok(())
}

pub fn encrypt_bytes(data: &[u8], encrypted_path: &Path, recipient: &str) -> Result<()> {
    commit_ciphertext(&encrypt_ciphertext(data, recipient)?, encrypted_path)
}

pub fn write_secure_temp_artifact(
    data: &[u8],
    encrypted_path: &Path,
    recipient: &str,
    key_dir: &Path,
) -> Result<()> {
    let ciphertext = encrypt_ciphertext(data, recipient)?;
    let (private, _) = signing_keys(key_dir, true)?;
    let signature: Signature = private.sign(&ciphertext);
    commit_ciphertext(&ciphertext, encrypted_path)?;
    let signature_path = prepare_write_path(&encrypted_path.with_added_extension("sig"))?;
    fs::write(signature_path, signature.to_der().as_bytes())
        .context("could not write artifact signature")
}

pub fn decrypt_file(encrypted_path: &Path, identity: &str) -> Result<Vec<u8>> {
    let encrypted_path = validate_existing_file(encrypted_path)?;
    decrypt_ciphertext(
        &fs::read(&encrypted_path).context("could not read encrypted artifact")?,
        identity,
    )
}

pub fn sign_file(path: &Path, key_dir: &Path) -> Result<()> {
    let path = validate_existing_file(path)?;
    let (private, _) = signing_keys(key_dir, true)?;
    let data = fs::read(&path).context("could not read encrypted artifact for signing")?;
    let signature: Signature = private.sign(&data);
    let signature_path = prepare_write_path(&path.with_added_extension("sig"))?;
    fs::write(signature_path, signature.to_der().as_bytes())
        .context("could not write artifact signature")?;
    Ok(())
}

fn verify_ciphertext_signature(data: &[u8], signature: &[u8], key_dir: &Path) -> Result<()> {
    let (_, public) = signing_keys(key_dir, false)?;
    let signature = Signature::from_der(signature).context("invalid artifact signature")?;
    public
        .verify(data, &signature)
        .context("signature verification failed")?;
    Ok(())
}

pub fn verify_signature(path: &Path, key_dir: &Path) -> Result<()> {
    let path = validate_existing_file(path)?;
    let data = fs::read(&path).context("could not read encrypted artifact for verification")?;
    let signature_path = validate_existing_file(&path.with_added_extension("sig"))?;
    let signature = fs::read(signature_path).context("could not read artifact signature")?;
    verify_ciphertext_signature(&data, &signature, key_dir)
}

fn decrypt_ciphertext(data: &[u8], identity: &str) -> Result<Vec<u8>> {
    let identity = parse_age_identity(identity)?;
    let decryptor = age::Decryptor::new(data).context("age decryption failed")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .context("age decryption failed")?;
    let mut plaintext = Vec::new();
    io::Read::read_to_end(&mut reader, &mut plaintext).context("age decryption failed")?;
    Ok(plaintext)
}

pub fn decrypt_verified_file(
    encrypted_path: &Path,
    identity: &str,
    key_dir: &Path,
) -> Result<Vec<u8>> {
    let encrypted_path = validate_existing_file(encrypted_path)?;
    let data = fs::read(&encrypted_path).context("could not read encrypted artifact")?;
    let signature_path = validate_existing_file(&encrypted_path.with_added_extension("sig"))?;
    let signature = fs::read(signature_path).context("could not read artifact signature")?;
    verify_ciphertext_signature(&data, &signature, key_dir)?;
    decrypt_ciphertext(&data, identity)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    #[test]
    fn untrusted_paths_reject_parent_traversal() {
        assert!(validate_untrusted_path(Path::new("../outside")).is_err());
        assert!(validate_untrusted_path(Path::new("safe/nested/file.age")).is_ok());
    }

    #[test]
    fn write_paths_reject_existing_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("outside.age");
        fs::write(&target, b"outside").unwrap();
        let link = root.path().join("artifact.age");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(prepare_write_path(&link).is_err());
    }

    #[test]
    fn exports_are_encrypted_only_to_the_receiving_side_and_tampering_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let identities = TransferIdentities::generate().unwrap();
        assert_ne!(identities.keepass.1, identities.vaultwarden.1);
        let key_dir = root.path().join("keys");
        let secret = b"synthetic-password-and-attachment";
        for (name, receiver, sender) in [
            (
                "keepass-export.age",
                &identities.vaultwarden,
                &identities.keepass,
            ),
            (
                "vaultwarden-export.age",
                &identities.keepass,
                &identities.vaultwarden,
            ),
        ] {
            let artifact = root.path().join(name);
            write_secure_temp_artifact(secret, &artifact, &receiver.1, &key_dir).unwrap();
            let ciphertext = fs::read(&artifact).unwrap();
            assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
            assert!(
                !ciphertext
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
            assert_eq!(
                decrypt_verified_file(&artifact, &receiver.0, &key_dir).unwrap(),
                secret
            );
            assert!(decrypt_verified_file(&artifact, &sender.0, &key_dir).is_err());
            assert!(encrypt_bytes(secret, &artifact, "invalid-recipient").is_err());
            assert_eq!(fs::read(&artifact).unwrap(), ciphertext);
            let mut modified = ciphertext;
            *modified.last_mut().unwrap() ^= 1;
            fs::write(&artifact, modified).unwrap();
            let error = decrypt_verified_file(&artifact, &receiver.0, &key_dir).unwrap_err();
            assert!(error.to_string().contains("signature verification failed"));
        }
        for entry in fs::read_dir(key_dir).unwrap() {
            let entry = entry.unwrap();
            let bytes = fs::read(entry.path()).unwrap();
            assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
            assert!(!bytes.windows(11).any(|window| window == b"PRIVATE KEY"));
        }
    }

    #[test]
    fn handoff_name_blocks_path_traversal() {
        assert_eq!(safe_handoff_name("../../escaped.txt"), "handoff");
        assert_eq!(safe_handoff_name("../"), "handoff");
    }

    #[test]
    fn handoff_name_preserves_spaces_and_unicode() {
        assert_eq!(safe_handoff_name("Archive Notes 2026.txt"), "handoff");
        assert_eq!(safe_handoff_name("Résumé_日本語.pdf"), "handoff");
    }

    #[test]
    fn fifo_handoff_delivers_data_without_escaping_or_leaving_files() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        let command = vec![
            "sh".to_string(),
            "-c".to_string(),
            r#"test "$(basename "$1")" = handoff && test "$(cat "$1")" = "$2""#.to_string(),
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
    fn fifo_rejects_placeholder_as_executable_or_multiple_arguments() {
        let staging = tempfile::tempdir().unwrap();
        for command in [
            vec!["{fifo}".to_string()],
            vec![
                "/bin/true".to_string(),
                "{fifo}".to_string(),
                "{fifo}".to_string(),
            ],
        ] {
            let error = run_with_fifo(&command, b"synthetic data", staging.path(), "sample.xml")
                .unwrap_err();
            assert!(error.to_string().contains("invalid handoff placeholder"));
            assert_eq!(fs::read_dir(staging.path()).unwrap().count(), 0);
        }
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
            fs::metadata(key_dir.join("p256-signing-private.pem.age"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn signing_rejects_missing_malformed_and_mismatched_keys() {
        let root = tempfile::tempdir().unwrap();
        let key_dir = root.path().join("keys");
        let artifact = root.path().join("artifact.age");
        fs::write(&artifact, b"synthetic ciphertext").unwrap();

        assert!(verify_signature(&artifact, &key_dir).is_err());
        assert!(!key_dir.exists());
        sign_file(&artifact, &key_dir).unwrap();
        verify_signature(&artifact, &key_dir).unwrap();
        let private = key_dir.join("p256-signing-private.pem.age");
        let public = key_dir.join("p256-signing-public.pem.age");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let original_public = fs::read(&public).unwrap();
        let other_dir = root.path().join("other-keys");
        sign_file(&artifact, &other_dir).unwrap();
        fs::copy(other_dir.join("p256-signing-public.pem.age"), &public).unwrap();
        assert!(sign_file(&artifact, &key_dir).is_err());
        assert!(verify_signature(&artifact, &key_dir).is_err());

        fs::write(&public, b"invalid public key").unwrap();
        assert!(verify_signature(&artifact, &key_dir).is_err());
        fs::remove_file(&public).unwrap();
        assert!(sign_file(&artifact, &key_dir).is_err());
        assert!(verify_signature(&artifact, &key_dir).is_err());
        assert!(!public.exists());
        fs::write(&public, original_public).unwrap();
        fs::write(&private, b"invalid private key").unwrap();
        assert!(sign_file(&artifact, &key_dir).is_err());
        assert!(verify_signature(&artifact, &key_dir).is_err());
        fs::remove_file(&private).unwrap();
        assert!(sign_file(&artifact, &key_dir).is_err());
        assert!(verify_signature(&artifact, &key_dir).is_err());
        assert!(!private.exists());
    }

    #[test]
    fn signing_rejects_missing_and_invalid_signatures() {
        let root = tempfile::tempdir().unwrap();
        let key_dir = root.path().join("keys");
        let artifact = root.path().join("artifact.age");
        fs::write(&artifact, b"synthetic ciphertext").unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        let signature = artifact.with_added_extension("sig");
        fs::remove_file(&signature).unwrap();
        assert!(verify_signature(&artifact, &key_dir).is_err());
        fs::write(&signature, b"not a DER signature").unwrap();
        assert!(verify_signature(&artifact, &key_dir).is_err());
    }

    #[test]
    fn openssl_and_rust_signatures_are_interoperable() {
        if !command_exists("openssl") {
            eprintln!("OpenSSL unavailable; skipping interoperability test");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let artifact = root.path().join("artifact.age");
        let key_dir = root.path().join("keys");
        let private = key_dir.join("p256-signing-private.pem.age");
        let public = key_dir.join("p256-signing-public.pem.age");
        fs::write(&artifact, b"synthetic ciphertext").unwrap();

        // Check a Rust-generated SEC1 key and DER signature with OpenSSL.
        sign_file(&artifact, &key_dir).unwrap();
        let identity = config_age_identity(false).unwrap();
        let recipient = age_recipient(&identity).unwrap();
        let verify_command = vec![
            "openssl".into(),
            "dgst".into(),
            "-sha256".into(),
            "-verify".into(),
            "{fifo}".into(),
            "-signature".into(),
            artifact
                .with_added_extension("sig")
                .to_string_lossy()
                .into(),
            artifact.to_string_lossy().into(),
        ];
        run_with_fifo(
            &verify_command,
            &decrypt_file(&public, &identity).unwrap(),
            root.path(),
            "public",
        )
        .unwrap();

        // Generate the traditional OpenSSL key format without a plaintext key handoff.
        let generated = Command::new("openssl")
            .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout"])
            .output()
            .unwrap();
        assert!(generated.status.success());
        let mut derive = Command::new("openssl")
            .args(["ec", "-pubout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        write_child_stdin(&mut derive, &generated.stdout, "could not provide test key").unwrap();
        let derived = derive.wait_with_output().unwrap();
        assert!(derived.status.success());
        encrypt_bytes(&generated.stdout, &private, &recipient).unwrap();
        encrypt_bytes(&derived.stdout, &public, &recipient).unwrap();

        let sign_command = vec![
            "openssl".into(),
            "dgst".into(),
            "-sha256".into(),
            "-sign".into(),
            "{fifo}".into(),
            "-out".into(),
            artifact
                .with_added_extension("sig")
                .to_string_lossy()
                .into(),
            artifact.to_string_lossy().into(),
        ];
        run_with_fifo(&sign_command, &generated.stdout, root.path(), "private").unwrap();
        verify_signature(&artifact, &key_dir).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        run_with_fifo(&verify_command, &derived.stdout, root.path(), "public").unwrap();

        let mut convert = Command::new("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        write_child_stdin(
            &mut convert,
            &generated.stdout,
            "could not provide test key",
        )
        .unwrap();
        let pkcs8 = convert.wait_with_output().unwrap();
        assert!(pkcs8.status.success());
        encrypt_bytes(&pkcs8.stdout, &private, &recipient).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        verify_signature(&artifact, &key_dir).unwrap();
    }

    #[test]
    fn native_pq_age_round_trips_and_rejects_tampering_and_wrong_identity() {
        let root = tempfile::tempdir().unwrap();
        let key_dir = root.path().join("keys");
        let artifact = root.path().join("artifact.age");
        let (identity, recipient) = generate_age_identity().unwrap();
        assert!(identity.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(recipient.starts_with("age1pq1"));
        encrypt_bytes(b"synthetic payload", &artifact, &recipient).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        assert_eq!(
            decrypt_verified_file(&artifact, &identity, &key_dir).unwrap(),
            b"synthetic payload"
        );

        let (other, _) = generate_age_identity().unwrap();
        assert!(decrypt_verified_file(&artifact, &other, &key_dir).is_err());

        let mut bytes = fs::read(&artifact).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&artifact, bytes).unwrap();
        assert!(decrypt_verified_file(&artifact, &identity, &key_dir).is_err());
    }

    #[test]
    fn classical_recipients_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let artifact = root.path().join("artifact.age");
        let classical = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        assert!(encrypt_bytes(b"x", &artifact, &classical).is_err());
        assert!(!artifact.exists());
    }
}
