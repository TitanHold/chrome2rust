use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDigestRecord {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyManifest {
    pub generated_at: DateTime<Utc>,
    pub tool_version: String,
    pub target_path: String,
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub merkle_root_sha256: String,
    pub artifacts: Vec<ArtifactDigestRecord>,
}

fn classify_artifact(rel: &str) -> String {
    let lower = rel.to_ascii_lowercase();
    if lower.contains("cache_data") || lower.contains("code cache") || lower.contains("gpucache") {
        "Cache".to_string()
    } else if lower.ends_with("history") || lower.ends_with("favicons") || lower.ends_with("top sites") {
        "BrowsingHistory".to_string()
    } else if lower.ends_with("cookies") || lower.ends_with("login data") || lower.ends_with("login data for account") {
        "CredentialsCookies".to_string()
    } else if lower.ends_with("web data") || lower.ends_with("local state") || lower.ends_with("preferences") {
        "ProfileWebData".to_string()
    } else if lower.contains("sessions") {
        "SessionData".to_string()
    } else if lower.contains("local storage") || lower.contains("session storage") || lower.contains("indexeddb") {
        "SiteStorage".to_string()
    } else if lower.contains("extensions") {
        "Extensions".to_string()
    } else {
        "Other".to_string()
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn sha256_file(path: &Path) -> Result<(String, u64), std::io::Error> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to hash symlink or non-regular file '{}'", path.display()),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    let mut f = opts.open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes a domain-separated SHA-256 Merkle root (RFC 6962 style):
/// - Leaves are hashed as `SHA-256(0x00 || leaf_bytes)`.
/// - Internal nodes are hashed as `SHA-256(0x01 || left || right)`.
/// - Unpaired trailing odd nodes are promoted unchanged (never duplicated) to prevent CVE-2012-2459 collisions.
pub fn compute_merkle_root(hex_hashes: &[String]) -> String {
    if hex_hashes.is_empty() {
        return hex_lower(&Sha256::digest([0x00u8]));
    }
    let mut layer: Vec<Vec<u8>> = hex_hashes
        .iter()
        .map(|h| {
            let mut hasher = Sha256::new();
            hasher.update([0x00u8]);
            hasher.update(h.as_bytes());
            hasher.finalize().to_vec()
        })
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                let mut h = Sha256::new();
                h.update([0x01u8]);
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(h.finalize().to_vec());
            } else {
                next.push(pair[0].clone());
            }
        }
        layer = next;
    }
    hex_lower(&layer[0])
}

/// Generates a deterministic read-only SHA-256 chain-of-custody manifest over files in `target_dir`.
pub fn generate_custody_manifest(target: &Path) -> std::io::Result<CustodyManifest> {
    let target_meta = std::fs::symlink_metadata(target)?;
    if is_symlink_or_reparse(&target_meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to follow symlink target '{}'", target.display()),
        ));
    }
    let mut files = Vec::new();
    if target_meta.file_type().is_file() {
        files.push(target.to_path_buf());
    } else if target_meta.file_type().is_dir() {
        for entry in WalkDir::new(target).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_file() {
                files.push(entry.into_path());
            }
        }
    }
    files.sort();

    let mut artifacts = Vec::new();
    let mut total_bytes = 0u64;
    let mut hashes = Vec::new();

    for f in files {
        let rel = if target_meta.file_type().is_dir() {
            f.strip_prefix(target)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| f.display().to_string())
        } else {
            f.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| f.display().to_string())
        };
        if let Ok((sha, sz)) = sha256_file(&f) {
            total_bytes = total_bytes.saturating_add(sz);
            hashes.push(format!("{}:{rel}:{}:{sha}", rel.len(), sha.len()));
            artifacts.push(ArtifactDigestRecord {
                category: classify_artifact(&rel),
                relative_path: rel,
                size_bytes: sz,
                sha256: sha,
            });
        }
    }

    Ok(CustodyManifest {
        generated_at: Utc::now(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        target_path: target.display().to_string(),
        artifact_count: artifacts.len(),
        total_bytes,
        merkle_root_sha256: compute_merkle_root(&hashes),
        artifacts,
    })
}

fn neutralize_csv_formula(cell: &str) -> String {
    let first = cell.as_bytes().first().copied();
    let trimmed_first = cell
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .as_bytes()
        .first()
        .copied();
    let is_formula_start = |b: Option<u8>| matches!(b, Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r'));
    if is_formula_start(first) || is_formula_start(trimmed_first) {
        format!("'{cell}")
    } else {
        cell.to_string()
    }
}

fn write_bytes_atomic_no_symlink(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink or non-regular file '{}'", dest.display()),
        ));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("custody");
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            if UNIX_O_NOFOLLOW != 0 {
                opts.custom_flags(UNIX_O_NOFOLLOW);
            }
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink or non-regular file '{}'", dest.display()),
        ));
    }
    if let Err(e) = std::fs::rename(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn write_custody_manifest(manifest: &CustodyManifest, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let ext = dest
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "csv" {
        let mut wtr = csv::Writer::from_writer(Vec::new());
        wtr.write_record(["Category", "Relative_Path", "Size_Bytes", "SHA256", "Merkle_Root"])?;
        for a in &manifest.artifacts {
            wtr.write_record([
                neutralize_csv_formula(&a.category),
                neutralize_csv_formula(&a.relative_path),
                a.size_bytes.to_string(),
                neutralize_csv_formula(&a.sha256),
                neutralize_csv_formula(&manifest.merkle_root_sha256),
            ])?;
        }
        let buf = wtr.into_inner()?;
        write_bytes_atomic_no_symlink(dest, &buf)?;
    } else {
        let json = serde_json::to_vec_pretty(manifest)?;
        write_bytes_atomic_no_symlink(dest, &json)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn neutralizes_csv_formula_characters_and_leading_whitespace_variants() {
        for raw in [
            "=cmd|' /C calc'!A0",
            "+1+1",
            "-2+3",
            "@SUM(1,2)",
            "\t=1",
            "\r=1",
            "   =HYPERLINK()",
        ] {
            let safe = neutralize_csv_formula(raw);
            assert!(
                safe.starts_with('\''),
                "expected formula prefix neutralization for {raw:?}, got {safe:?}"
            );
        }
        assert_eq!(neutralize_csv_formula("Default/History"), "Default/History");

        let tmp = TempDir::new().unwrap();
        let csv_path = tmp.path().join("custody.csv");
        let manifest = CustodyManifest {
            generated_at: Utc::now(),
            tool_version: "0.2.2".to_string(),
            target_path: "evidence".to_string(),
            artifact_count: 1,
            total_bytes: 12,
            merkle_root_sha256: "a".repeat(64),
            artifacts: vec![ArtifactDigestRecord {
                relative_path: " =cmd|' /C calc'!A0".to_string(),
                size_bytes: 12,
                sha256: "b".repeat(64),
                category: "Other".to_string(),
            }],
        };
        write_custody_manifest(&manifest, &csv_path).unwrap();
        let body = std::fs::read_to_string(&csv_path).unwrap();
        assert!(
            body.contains("' =cmd|' /C calc'!A0"),
            "CSV missing neutralized cell: {body}"
        );
    }

    #[test]
    fn merkle_root_prevents_odd_leaf_duplication_and_separates_domains() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let root_odd = compute_merkle_root(&[a.clone(), b.clone(), c.clone()]);
        let root_dup = compute_merkle_root(&[a, b, c.clone(), c]);
        assert_ne!(
            root_odd, root_dup,
            "CVE-2012-2459 odd-leaf duplication collision detected"
        );
    }
}
