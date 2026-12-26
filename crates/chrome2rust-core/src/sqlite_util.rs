use crate::error::ChromeError;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::path::Path;
use tempfile::TempDir;

/// Holds a forensic read-only SQLite connection opened against a safe temporary snapshot
/// (including `-wal`, `-shm`, and `-journal` sidecars) so live browser locks never block reads
/// and original evidence is never modified.
pub struct ForensicSqlite {
    pub conn: Connection,
    _temp_dir: TempDir,
}

const MAX_SNAPSHOT_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety cap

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

fn copy_regular_file_bounded(src: &Path, dst: &Path, max_bytes: u64) -> Result<u64, ChromeError> {
    use std::io::{Read, Write};
    let meta = std::fs::symlink_metadata(src).map_err(|e| ChromeError::Io {
        path: src.display().to_string(),
        source: e,
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(ChromeError::InvalidFormat(format!(
            "Refusing symlink or non-regular SQLite file: {}",
            src.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(ChromeError::InvalidFormat(format!(
            "SQLite file exceeds {} byte snapshot limit: {}",
            max_bytes,
            src.display()
        )));
    }
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            open_opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    let mut reader = open_opts.open(src).map_err(|e| ChromeError::Io {
        path: src.display().to_string(),
        source: e,
    })?;
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| ChromeError::Io {
            path: dst.display().to_string(),
            source: e,
        })?;
    let mut limited = (&mut reader).take(max_bytes.saturating_add(1));
    let copied = std::io::copy(&mut limited, &mut writer).map_err(|e| ChromeError::Io {
        path: src.display().to_string(),
        source: e,
    })?;
    if copied > max_bytes {
        return Err(ChromeError::InvalidFormat(format!(
            "SQLite file grew beyond {} byte snapshot limit: {}",
            max_bytes,
            src.display()
        )));
    }
    writer.flush().map_err(|e| ChromeError::Io {
        path: dst.display().to_string(),
        source: e,
    })?;
    Ok(copied)
}

impl ForensicSqlite {
    pub fn open_snapshot(db_path: &Path) -> Result<Self, ChromeError> {
        let meta = match std::fs::symlink_metadata(db_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ChromeError::NotFound(db_path.display().to_string()));
            }
            Err(e) => {
                return Err(ChromeError::Io {
                    path: db_path.display().to_string(),
                    source: e,
                });
            }
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(ChromeError::InvalidFormat(format!(
                "Refusing symlink or non-regular SQLite database: {}",
                db_path.display()
            )));
        }
        if meta.len() < 16 {
            return Err(ChromeError::InvalidFormat(format!(
                "SQLite file too small ({} bytes): {}",
                meta.len(),
                db_path.display()
            )));
        }

        let temp_dir = TempDir::new().map_err(|e| ChromeError::Io {
            path: db_path.display().to_string(),
            source: e,
        })?;

        let file_name = db_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "db.sqlite".to_string());
        let dest_db = temp_dir.path().join(&file_name);

        copy_regular_file_bounded(db_path, &dest_db, MAX_SNAPSHOT_FILE_BYTES)?;

        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar_src = std::path::PathBuf::from(format!("{}{}", db_path.display(), suffix));
            match std::fs::symlink_metadata(&sidecar_src) {
                Ok(sm) => {
                    if is_symlink_or_reparse(&sm) || !sm.file_type().is_file() {
                        return Err(ChromeError::InvalidFormat(format!(
                            "Refusing symlink or non-regular SQLite sidecar: {}",
                            sidecar_src.display()
                        )));
                    }
                    let sidecar_dst = std::path::PathBuf::from(format!("{}{}", dest_db.display(), suffix));
                    if let Err(e) = copy_regular_file_bounded(&sidecar_src, &sidecar_dst, MAX_SNAPSHOT_FILE_BYTES) {
                        // Ignore a vanishing sidecar raced with browser checkpoint/unlink, propagate real I/O errors.
                        if matches!(&e, ChromeError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
                        {
                            continue;
                        }
                        return Err(e);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ChromeError::Io {
                        path: sidecar_src.display().to_string(),
                        source: e,
                    });
                }
            }
        }

        // Open RW on the *temp copy* when WAL or rollback journal exists so SQLite recovers uncommitted frames.
        // Original files on disk are NEVER touched.
        let has_wal = Path::new(&format!("{}-wal", dest_db.display())).is_file();
        let has_journal = Path::new(&format!("{}-journal", dest_db.display())).is_file();
        let flags = if has_wal || has_journal {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };

        let conn = Connection::open_with_flags(&dest_db, flags).map_err(|e| ChromeError::Sqlite {
            path: db_path.display().to_string(),
            message: e.to_string(),
        })?;

        if has_wal && let Err(e) = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(())) {
            tracing::warn!(path = %db_path.display(), error = %e, "SQLite WAL checkpoint failed on snapshot");
        }

        Ok(Self {
            conn,
            _temp_dir: temp_dir,
        })
    }

    pub fn list_tables(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        if let Ok(mut stmt) = self.conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")
            && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0))
        {
            for name in rows.flatten() {
                out.insert(name);
            }
        }
        out
    }

    pub fn table_columns(&self, table: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        // Sanitize identifier to alphanumeric/underscore
        if !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return out;
        }
        let sql = format!("PRAGMA table_info({table})");
        if let Ok(mut stmt) = self.conn.prepare(&sql)
            && let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1))
        {
            for col in rows.flatten() {
                out.insert(col);
            }
        }
        out
    }

    pub fn meta_value(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get::<_, rusqlite::types::Value>(0)
            })
            .ok()
            .and_then(|v| match v {
                rusqlite::types::Value::Text(s) => Some(s),
                rusqlite::types::Value::Integer(i) => Some(i.to_string()),
                _ => None,
            })
    }
}
