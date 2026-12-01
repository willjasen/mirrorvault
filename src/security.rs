use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
    let recipient = Command::new("age-keygen")
        .args(["-y", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(identity_text.as_bytes())?;
            let output = child.wait_with_output()?;
            Ok(output)
        })
        .context("failed to derive age recipient")?;
    if !recipient.status.success() {
        bail!("failed to derive age recipient");
    }
    Ok((
        identity_text,
        String::from_utf8(recipient.stdout)?.trim().to_string(),
    ))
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
    fs::create_dir_all(staging_dir)?;
    let handoff_dir = tempfile::Builder::new()
        .prefix(".handoff-")
        .tempdir_in(staging_dir)
        .context("could not create secure handoff directory")?;
    let handoff_path = handoff_dir.path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(handoff_path, fs::Permissions::from_mode(0o700))?;
        let fifo = handoff_path.join(safe_handoff_name(display_name));
        let c_fifo = std::ffi::CString::new(fifo.to_string_lossy().as_bytes())?;
        if unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) } != 0 {
            bail!("could not create secure named pipe");
        }
        let fifo_for_writer = fifo.clone();
        let data = data.to_vec();
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            let mut handle = std::fs::OpenOptions::new()
                .write(true)
                .open(fifo_for_writer);
            if let Ok(ref mut file) = handle {
                let _ = file.write_all(&data);
            }
        });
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
        let status = Command::new(&resolved[0]).args(&resolved[1..]).status();
        writer.join().ok();
        if !status?.success() {
            bail!("secure FIFO command failed");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (command, data, staging_dir, display_name);
        bail!("secure named-pipe handoffs are only supported on Unix");
    }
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
    child
        .stdin
        .take()
        .context("age stdin unavailable")?
        .write_all(data)?;
    if !child.wait()?.success() {
        bail!("age encryption failed");
    }
    Ok(())
}

pub fn decrypt_file(encrypted_path: &Path, identity: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("age")
        .args(["--decrypt", "-i", "-"])
        .arg(encrypted_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("age stdin unavailable")?
        .write_all(identity.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("age decryption failed");
    }
    Ok(output.stdout)
}

pub fn sign_and_verify(path: &Path, key_dir: &Path) -> Result<()> {
    fs::create_dir_all(key_dir)?;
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_name_blocks_path_traversal() {
        assert_eq!(safe_handoff_name("../../escaped.txt"), "escaped.txt");
        assert_eq!(safe_handoff_name("../"), "handoff");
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
}
