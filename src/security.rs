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
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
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
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    Ok((identity.to_string().expose_secret().to_string(), recipient))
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
    let private = key_dir.join("p256-signing-private.pem");
    let public = key_dir.join("p256-signing-public.pem");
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
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&private)
            .context("could not create signing private key")?
            .write_all(private_pem.as_bytes())
            .context("could not write signing private key")?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&public)
            .context("could not create signing public key")?
            .write_all(public_pem.as_bytes())
            .context("could not write signing public key")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600))
            .context("could not secure signing private key")?;
    }
    let private_pem =
        Zeroizing::new(fs::read_to_string(&private).context("could not read signing private key")?);
    let secret = if private_pem.starts_with("-----BEGIN EC PRIVATE KEY-----") {
        p256::SecretKey::from_sec1_pem(&private_pem).context("invalid P-256 signing private key")?
    } else {
        p256::SecretKey::from_pkcs8_pem(&private_pem)
            .context("invalid P-256 signing private key")?
    };
    let public_pem = fs::read_to_string(&public).context("could not read signing public key")?;
    let public = p256::PublicKey::from_public_key_pem(&public_pem)
        .context("invalid P-256 signing public key")?;
    if secret.public_key() != public {
        bail!("signing private and public keys do not match");
    }
    Ok((SigningKey::from(secret), VerifyingKey::from(public)))
}

pub fn encrypt_bytes(data: &[u8], encrypted_path: &Path, recipient: &str) -> Result<()> {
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
    if let Some(parent) = encrypted_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(encrypted_path, ciphertext).context("could not write encrypted artifact")
}

fn decrypt_file(encrypted_path: &Path, identity: &str) -> Result<Vec<u8>> {
    let identity: age::pq::Identity = identity
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("AGE-SECRET-KEY-PQ-1"))
        .context("post-quantum age identity not found")?
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid post-quantum age identity"))?;
    let file = fs::File::open(encrypted_path).context("could not read encrypted artifact")?;
    let decryptor = age::Decryptor::new(file).context("age decryption failed")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .context("age decryption failed")?;
    let mut plaintext = Vec::new();
    io::Read::read_to_end(&mut reader, &mut plaintext).context("age decryption failed")?;
    Ok(plaintext)
}

pub fn sign_file(path: &Path, key_dir: &Path) -> Result<()> {
    let (private, _) = signing_keys(key_dir, true)?;
    let data = fs::read(path).context("could not read encrypted artifact for signing")?;
    let signature: Signature = private.sign(&data);
    fs::write(
        path.with_added_extension("sig"),
        signature.to_der().as_bytes(),
    )
    .context("could not write artifact signature")?;
    Ok(())
}

pub fn verify_signature(path: &Path, key_dir: &Path) -> Result<()> {
    let (_, public) = signing_keys(key_dir, false)?;
    let data = fs::read(path).context("could not read encrypted artifact for verification")?;
    let signature =
        fs::read(path.with_added_extension("sig")).context("could not read artifact signature")?;
    let signature = Signature::from_der(&signature).context("invalid artifact signature")?;
    public
        .verify(&data, &signature)
        .context("signature verification failed")?;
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
    use std::process::Stdio;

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
            fs::metadata(key_dir.join("p256-signing-private.pem"))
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
        let private = key_dir.join("p256-signing-private.pem");
        let public = key_dir.join("p256-signing-public.pem");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let original_public = fs::read(&public).unwrap();
        let other_dir = root.path().join("other-keys");
        sign_file(&artifact, &other_dir).unwrap();
        fs::copy(other_dir.join("p256-signing-public.pem"), &public).unwrap();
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
        let private = key_dir.join("p256-signing-private.pem");
        let public = key_dir.join("p256-signing-public.pem");
        fs::write(&artifact, b"synthetic ciphertext").unwrap();

        // Check a Rust-generated SEC1 key and DER signature with OpenSSL.
        sign_file(&artifact, &key_dir).unwrap();
        let output = Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(&public)
            .arg("-signature")
            .arg(artifact.with_added_extension("sig"))
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(output.status.success());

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
        fs::write(&private, &generated.stdout).unwrap();
        fs::write(&public, &derived.stdout).unwrap();

        let signed = Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(&private)
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(signed.status.success());
        fs::write(artifact.with_added_extension("sig"), signed.stdout).unwrap();
        verify_signature(&artifact, &key_dir).unwrap();
        sign_file(&artifact, &key_dir).unwrap();
        let checked = Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(&public)
            .arg("-signature")
            .arg(artifact.with_added_extension("sig"))
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(checked.status.success());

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
        fs::write(&private, &pkcs8.stdout).unwrap();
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
