use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use rand::Rng;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tar::Archive;
use thiserror::Error;

use crate::vault::sha256_hex;

const REPO: &str = "felipealvarenga/initme";
const MAX_RELEASE_BYTES: usize = 50 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error(
        "unsupported platform: no prebuilt binary for {os}/{arch}; build from source or use Docker"
    )]
    UnsupportedPlatform {
        os: &'static str,
        arch: &'static str,
    },
    #[error("invalid release version '{0}'")]
    InvalidVersion(String),
    #[error("http request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("release asset download failed (HTTP {status}) for {url}")]
    HttpStatus { status: u16, url: String },
    #[error("download exceeded size limit of {0} bytes")]
    TooLarge(usize),
    #[error("checksum for '{0}' not found in SHA256SUMS.txt")]
    MissingChecksum(String),
    #[error("SHA-256 mismatch for '{asset}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        asset: String,
        expected: String,
        actual: String,
    },
    #[error("binary 'initme' not found inside release archive")]
    MissingBinary,
    #[error("permission denied writing to {}; retry with sudo", path.display())]
    PermissionDenied { path: PathBuf },
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    UpToDate {
        current: String,
    },
    Available {
        current: String,
        latest: String,
        tag: String,
    },
    Updated {
        from: String,
        to: String,
        exe_path: PathBuf,
    },
}

#[derive(Debug, Deserialize)]
struct LatestRelease {
    tag_name: String,
}

pub async fn run_update(
    check_only: bool,
    requested_version: Option<&str>,
) -> Result<UpdateOutcome, UpdateError> {
    let target = current_target()?;
    let current = env!("CARGO_PKG_VERSION").to_string();

    let client = reqwest::Client::builder()
        .user_agent(format!("initme/{current}"))
        .build()?;

    let tag = match requested_version {
        Some(v) => normalize_tag(v)?,
        None => fetch_latest_tag(&client).await?,
    };
    let target_version = tag.trim_start_matches('v').to_string();

    if current == target_version {
        return Ok(UpdateOutcome::UpToDate { current });
    }
    if check_only {
        return Ok(UpdateOutcome::Available {
            current,
            latest: target_version,
            tag,
        });
    }

    let asset = format!("initme-{tag}-{target}.tar.gz");
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");
    let sums_url = format!("{base}/SHA256SUMS.txt");
    let asset_url = format!("{base}/{asset}");

    let sums_bytes = download_bounded(&client, &sums_url, MAX_SUMS_BYTES).await?;
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let expected_sha = parse_sha256sums(&sums_text, &asset)
        .ok_or_else(|| UpdateError::MissingChecksum(asset.clone()))?;

    let tarball = download_bounded(&client, &asset_url, MAX_RELEASE_BYTES).await?;
    let actual_sha = sha256_hex(&tarball);
    if !bool::from(actual_sha.as_bytes().ct_eq(expected_sha.as_bytes())) {
        return Err(UpdateError::ChecksumMismatch {
            asset,
            expected: expected_sha,
            actual: actual_sha,
        });
    }

    let binary = extract_binary_from_tarball(&tarball)?;
    let exe_path = fs::canonicalize(std::env::current_exe()?)?;
    atomic_replace_executable(&exe_path, &binary)?;

    Ok(UpdateOutcome::Updated {
        from: current,
        to: target_version,
        exe_path,
    })
}

fn current_target() -> Result<&'static str, UpdateError> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        (os, arch) => Err(UpdateError::UnsupportedPlatform { os, arch }),
    }
}

fn normalize_tag(raw: &str) -> Result<String, UpdateError> {
    let trimmed = raw.trim();
    let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let valid = !without_v.is_empty()
        && without_v.len() <= 64
        && without_v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !without_v.contains("..");
    if !valid {
        return Err(UpdateError::InvalidVersion(raw.to_string()));
    }
    Ok(format!("v{without_v}"))
}

async fn fetch_latest_tag(client: &reqwest::Client) -> Result<String, UpdateError> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(UpdateError::HttpStatus {
            status: resp.status().as_u16(),
            url,
        });
    }
    let release: LatestRelease = resp.json().await?;
    normalize_tag(&release.tag_name)
}

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, UpdateError> {
    let mut resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(UpdateError::HttpStatus {
            status: resp.status().as_u16(),
            url: url.to_string(),
        });
    }
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(UpdateError::TooLarge(max_bytes));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(UpdateError::TooLarge(max_bytes));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_sha256sums(sums: &str, asset_name: &str) -> Option<String> {
    for line in sums.lines() {
        let trimmed = line.trim();
        let Some((hash, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let filename = rest.trim().trim_start_matches('*');
        if filename == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn extract_binary_from_tarball(tarball: &[u8]) -> Result<Vec<u8>, UpdateError> {
    let gz = GzDecoder::new(tarball);
    let mut archive = Archive::new(gz);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?;
        let is_initme = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "initme");
        if !is_initme {
            continue;
        }
        let mut buf = Vec::new();
        let limit = u64::try_from(MAX_RELEASE_BYTES).unwrap_or(u64::MAX);
        let mut limited = (&mut entry).take(limit.saturating_add(1));
        limited.read_to_end(&mut buf)?;
        if buf.len() > MAX_RELEASE_BYTES {
            return Err(UpdateError::TooLarge(MAX_RELEASE_BYTES));
        }
        return Ok(buf);
    }
    Err(UpdateError::MissingBinary)
}

fn atomic_replace_executable(exe_path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let parent = exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut nonce = [0_u8; 8];
    rand::rng().fill_bytes(&mut nonce);
    let tmp_path = parent.join(format!(".initme-update-{}", hex::encode(nonce)));

    let write_res = (|| -> Result<(), io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_perm_err(err, exe_path));
    }

    if let Err(err) = fs::rename(&tmp_path, exe_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(map_perm_err(err, exe_path));
    }

    Ok(())
}

fn map_perm_err(err: io::Error, path: &Path) -> UpdateError {
    if err.kind() == io::ErrorKind::PermissionDenied {
        UpdateError::PermissionDenied {
            path: path.to_path_buf(),
        }
    } else {
        UpdateError::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;

    #[test]
    fn normalize_tag_validates_and_prefixes_v() {
        assert_eq!(normalize_tag("0.1.4").ok(), Some("v0.1.4".to_string()));
        assert_eq!(normalize_tag("v0.1.4").ok(), Some("v0.1.4".to_string()));
        assert_eq!(
            normalize_tag("v1.0.0-rc.1").ok(),
            Some("v1.0.0-rc.1".to_string())
        );
        assert!(normalize_tag("").is_err());
        assert!(normalize_tag("../evil").is_err());
        assert!(normalize_tag("v0.1.4/foo").is_err());
    }

    #[test]
    fn parse_sha256sums_matches_exact_asset_and_rejects_malformed() {
        let valid_hash = "a".repeat(64);
        let sums = format!(
            "{valid_hash}  braind-v0.1.4-x86_64-unknown-linux-gnu.tar.gz\n\
             short  braind-v0.1.4-bad.tar.gz\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "braind-v0.1.4-x86_64-unknown-linux-gnu.tar.gz"),
            Some(valid_hash)
        );
        assert_eq!(parse_sha256sums(&sums, "braind-v0.1.4-bad.tar.gz"), None);
        assert_eq!(parse_sha256sums(&sums, "other.tar.gz"), None);
    }

    #[test]
    fn extract_binary_from_tarball_finds_braind() -> Result<(), Box<dyn std::error::Error>> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let payload = b"#!/bin/sh\necho initme-test\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(payload.len())?);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(
                &mut header,
                "initme-v0.2.0-x86_64-unknown-linux-musl/initme",
                &payload[..],
            )?;
            builder.finish()?;
        }
        let tarball = gz.finish()?;
        let extracted = extract_binary_from_tarball(&tarball)?;
        assert_eq!(extracted, b"#!/bin/sh\necho initme-test\n");
        Ok(())
    }

    #[test]
    fn atomic_replace_swaps_executable_in_place() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let exe = tmp.path().join("braind");
        fs::write(&exe, b"old-binary")?;

        atomic_replace_executable(&exe, b"new-binary")?;
        assert_eq!(fs::read(&exe)?, b"new-binary");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exe)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // No leftover staging temp files.
        let entries: Vec<_> = fs::read_dir(tmp.path())?.flatten().collect();
        assert_eq!(entries.len(), 1);
        Ok(())
    }
}
