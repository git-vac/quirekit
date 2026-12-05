use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use minisign::{PublicKey, SecretKey, SecretKeyBox, SignatureBox};
use sha2::{Digest, Sha256};

use crate::input;

fn external_key(root: &Path, path: &Path) -> Result<PathBuf> {
    input::checked_entry(path, false).context("opening external key file")?;
    let path = path.canonicalize().context("resolving external key file")?;
    ensure!(
        !path.starts_with(root),
        "key file must be outside the bundle directory"
    );
    Ok(path)
}

fn fingerprint(key: &PublicKey) -> String {
    format!("{:x}", Sha256::digest(key.to_bytes()))
}

pub fn sign(root: &Path, path: &Path, manifest: &[u8]) -> Result<(Vec<u8>, String)> {
    let path = external_key(root, path)?;
    let boxed =
        SecretKeyBox::from(fs::read_to_string(path).context("reading Minisign secret key")?);
    let secret = SecretKey::from_unencrypted_box(boxed.clone())
        .or_else(|_| SecretKey::from_box(boxed, None))
        .context("loading Minisign secret key")?;
    let public = PublicKey::from_secret_key(&secret).context("deriving Minisign public key")?;
    let detached = minisign::sign(
        Some(&public),
        &secret,
        manifest,
        Some("Quirekit manifest"),
        None,
    )
    .context("signing the exact manifest bytes")?;
    Ok((detached.to_bytes(), fingerprint(&public)))
}

pub fn verify(
    root: &Path,
    path: &Path,
    detached: &Path,
    manifest: &[u8],
    expected: Option<&str>,
) -> Result<String> {
    let path = external_key(root, path)?;
    let key = PublicKey::from_file(path).context("loading Minisign public key")?;
    let fingerprint = fingerprint(&key);
    if let Some(expected) = expected {
        ensure!(
            expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "expected fingerprint must be a 64-digit hexadecimal SHA-256 value"
        );
        ensure!(
            expected.eq_ignore_ascii_case(&fingerprint),
            "Minisign public key fingerprint mismatch"
        );
    }
    let detached = SignatureBox::from_file(detached).context("reading manifest.json.minisig")?;
    minisign::verify(&key, &detached, Cursor::new(manifest), true, false, false)
        .context("manifest signature verification failed")?;
    Ok(fingerprint)
}
