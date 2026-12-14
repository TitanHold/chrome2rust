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

fn sha256_file(path: &Path) -> Result<(String, u64), std::io::Error> {
    let mut f = std::fs::File::open(path)?;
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

/// Computes a balanced binary SHA-256 Merkle root over ordered artifact leaf hashes (RFC 6234).
pub fn compute_merkle_root(hex_hashes: &[String]) -> String {
    if hex_hashes.is_empty() {
        return hex_lower(&Sha256::digest(b""));
    }
    let mut layer: Vec<Vec<u8>> = hex_hashes
        .iter()
        .map(|h| Sha256::digest(h.as_bytes()).to_vec())
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let mut h = Sha256::new();
            h.update(&pair[0]);
            if pair.len() == 2 {
                h.update(&pair[1]);
            } else {
                h.update(&pair[0]);
            }
            next.push(h.finalize().to_vec());
        }
        layer = next;
    }
    let mut out = String::with_capacity(64);
    for b in &layer[0] {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Generates a deterministic read-only SHA-256 chain-of-custody manifest over files in `target_dir`.
pub fn generate_custody_manifest(target: &Path) -> std::io::Result<CustodyManifest> {
    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
    } else if target.is_dir() {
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
        let rel = if target.is_dir() {
            f.strip_prefix(target)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| f.display().to_string())
        } else {
            f.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| f.display().to_string())
        };
        if let Ok((sha, sz)) = sha256_file(&f) {
            total_bytes += sz;
            hashes.push(format!("{rel}:{sha}"));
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

pub fn write_custody_manifest(manifest: &CustodyManifest, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let ext = dest
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "csv" {
        let mut wtr = csv::Writer::from_path(dest)?;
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
        wtr.flush()?;
    } else {
        std::fs::write(dest, serde_json::to_string_pretty(manifest)?)?;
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
}
