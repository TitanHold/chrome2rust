#![forbid(unsafe_code)]

use chrome2rust_cache::carve_images::ImageCarveTableProvider;
use chrome2rust_cache::carve_video::VideoCarveTableProvider;
use chrome2rust_cache::export::{ExtractFilenameMode, ExtractOptions, extract_cache_entries_tracked};
use chrome2rust_cache::simple::parse_simple_entry_file;
use chrome2rust_cache::{CacheScanOptions, CacheSortField, load_cache_from_paths, sort_cache_entries};
use chrome2rust_core::crypto::CryptoOptions;
use chrome2rust_core::discovery::{
    ArtifactFormat, ArtifactSniffer, UnifiedBrowserKind, discover_local_browsers, resolve_target_path,
};
use chrome2rust_forensics::custody::{generate_custody_manifest, write_custody_manifest};
use chrome2rust_forensics::providers::{build_browser_tool_provider_by_id, build_browser_tool_providers};
use chrome2rust_forensics::search_queries::SearchQueriesTableProvider;
use chrome2rust_forensics::unified::{
    UnifiedAddonsTableProvider, UnifiedAutofillTableProvider, UnifiedBookmarksTableProvider,
    UnifiedDownloadsTableProvider, UnifiedHistoryTableProvider, UnifiedQueryOptions,
};
use chrome2rust_forensics::{AnalysisOptions, analyze_user_data};
use chrome2rust_report::{ReportFormat, write_report};
pub use guap_mcp::PolicyMode;
use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, MAX_JSONRPC_LINE_BYTES, McpServerRegistry, McpToolError,
    RollbackSnapshot, validate_against_schema,
};
use guap_table::{FilterExpr, GuapQuery, SortDirection, TableData, TableProvider, TableQuery, TableSchema};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info};

const MAX_ROLLBACK_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROLLBACK_RECEIPT_BYTES: usize = 10 * 1024 * 1024;
const MAX_SNAPSHOT_ID_LEN: usize = 128;
const ROLLBACK_FILE_SUFFIX: &str = ".rollback.json";
static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn apply_open_no_symlink(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

fn write_bytes_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating parent directory for '{}': {e}", path.display()))?;
    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("restore");
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_open_no_symlink(&mut opts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed staging restore file for '{}': {e}", path.display()));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed restoring '{}': {e}", path.display()));
    }
    Ok(())
}

fn check_protected_roots(path_str: &str, protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    let candidate = Path::new(path_str);
    for root in protected_roots {
        if guap_table::try_is_inside_root(candidate, root).unwrap_or(true) {
            return Err(json!({
                "code": -32003,
                "message": format!(
                    "SAFETY REFUSAL: path '{path_str}' falls inside protected root '{}' (or could not be safely validated)",
                    root.display()
                )
            }));
        }
    }
    Ok(())
}

fn validate_write_targets_against_roots(args: &Value, keys: &[&str], protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    for key in keys {
        if let Some(p) = args
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            check_protected_roots(p, protected_roots)?;
        }
    }
    Ok(())
}

fn validate_snapshot_id(snapshot_id: &str) -> bool {
    !snapshot_id.is_empty()
        && snapshot_id.len() <= MAX_SNAPSHOT_ID_LEN
        && !snapshot_id.starts_with('.')
        && !snapshot_id.contains("..")
        && snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn ensure_rollback_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rollback directory path must not be empty",
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must not be a symlink", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback path '{}' is not a directory", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must be a real directory", dir.display()),
                ));
            }
        }
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

fn verify_existing_rollback_dir(dir: &Path) -> Result<(), JsonRpcError> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' is unavailable",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' must be a non-symlink directory",
            dir.display()
        )));
    }
    Ok(())
}

fn rollback_snapshot_path(dir: &Path, snapshot_id: &str) -> Result<PathBuf, JsonRpcError> {
    if !validate_snapshot_id(snapshot_id) {
        return Err(JsonRpcError::policy_denied(
            "SAFETY REFUSAL: invalid rollback snapshot_id",
        ));
    }
    Ok(dir.join(format!("{snapshot_id}{ROLLBACK_FILE_SUFFIX}")))
}

fn persist_snapshot_atomic(dir: &Path, snapshot: &RollbackSnapshot) -> std::io::Result<()> {
    if !validate_snapshot_id(&snapshot.snapshot_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid rollback snapshot_id",
        ));
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("rollback directory '{}' must be a non-symlink directory", dir.display()),
        ));
    }

    let bytes =
        serde_json::to_vec_pretty(snapshot).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "rollback snapshot '{}' exceeds {} byte limit",
                snapshot.snapshot_id, MAX_ROLLBACK_RECEIPT_BYTES
            ),
        ));
    }

    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!(
        ".{}.{}.{nanos}.{seq}.tmp",
        snapshot.snapshot_id,
        std::process::id()
    ));
    let dst_path = dir.join(format!("{}{ROLLBACK_FILE_SUFFIX}", snapshot.snapshot_id));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, &dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn read_verified_snapshot_file(
    dir: &Path,
    snapshot: &RollbackSnapshot,
) -> Result<(PathBuf, RollbackSnapshot), JsonRpcError> {
    verify_existing_rollback_dir(dir)?;
    let path = rollback_snapshot_path(dir, &snapshot.snapshot_id)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was already consumed",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a regular file",
            snapshot.snapshot_id
        )));
    }
    if meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64 {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    apply_open_no_symlink(&mut open_opts);
    let file = open_opts.open(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' could not be opened",
            snapshot.snapshot_id
        ))
    })?;
    let open_meta = file.metadata().map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' metadata unavailable",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&open_meta)
        || !open_meta.file_type().is_file()
        || !same_file_identity(&meta, &open_meta)
        || open_meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64
    {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a valid bounded regular file",
            snapshot.snapshot_id
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' could not be read",
                snapshot.snapshot_id
            ))
        })?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let recorded: RollbackSnapshot = serde_json::from_slice(&bytes).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is malformed",
            snapshot.snapshot_id
        ))
    })?;
    if recorded.snapshot_id != snapshot.snapshot_id || recorded != *snapshot {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
            snapshot.snapshot_id
        )));
    }
    Ok((path, recorded))
}

#[derive(Debug, Default)]
struct IssuedSnapshotRegistry {
    entries: BTreeMap<String, RollbackSnapshot>,
    storage_dir: Option<PathBuf>,
}

impl IssuedSnapshotRegistry {
    fn with_dir(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        ensure_rollback_dir(&dir)?;
        Ok(Self {
            entries: BTreeMap::new(),
            storage_dir: Some(dir),
        })
    }

    fn record(&mut self, snapshot: RollbackSnapshot) {
        if !snapshot.restorable || !validate_snapshot_id(&snapshot.snapshot_id) {
            return;
        }
        if let Some(ref dir) = self.storage_dir
            && let Err(e) = persist_snapshot_atomic(dir, &snapshot)
        {
            error!(
                snapshot_id = %snapshot.snapshot_id,
                error = %e,
                "Failed persisting live rollback snapshot"
            );
            return;
        }
        self.entries.insert(snapshot.snapshot_id.clone(), snapshot);
    }

    fn verify_and_consume(&mut self, snapshot: &RollbackSnapshot) -> Result<RollbackSnapshot, JsonRpcError> {
        if let Some(ref dir) = self.storage_dir {
            let (path, recorded) = read_verified_snapshot_file(dir, snapshot)?;
            fs::remove_file(&path).map_err(|_| {
                JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: rollback snapshot '{}' could not be consumed or was already used",
                    snapshot.snapshot_id
                ))
            })?;
            self.entries.remove(&snapshot.snapshot_id);
            return Ok(recorded);
        }

        let Some(recorded) = self.entries.get(&snapshot.snapshot_id) else {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was modified",
                snapshot.snapshot_id
            )));
        };
        if recorded.snapshot_id != snapshot.snapshot_id || recorded != snapshot {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was modified",
                snapshot.snapshot_id
            )));
        }
        Ok(self.entries.remove(&snapshot.snapshot_id).expect("checked above"))
    }
}

static ISSUED_ROLLBACK_SNAPSHOTS: OnceLock<Mutex<IssuedSnapshotRegistry>> = OnceLock::new();

fn issued_snapshots_store() -> &'static Mutex<IssuedSnapshotRegistry> {
    ISSUED_ROLLBACK_SNAPSHOTS.get_or_init(|| Mutex::new(IssuedSnapshotRegistry::default()))
}

fn record_issued_snapshot(registry: &Mutex<IssuedSnapshotRegistry>, snapshot: RollbackSnapshot) {
    let mut guard = registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.record(snapshot);
}

fn record_issued_snapshot_from_value(registry: &Mutex<IssuedSnapshotRegistry>, val: &Value) {
    let candidate = val
        .get("rollback_snapshot")
        .or_else(|| val.pointer("/structuredContent/rollback_snapshot"));
    if let Some(snap_val) = candidate
        && let Ok(snap) = serde_json::from_value::<RollbackSnapshot>(snap_val.clone())
    {
        record_issued_snapshot(registry, snap);
    }
}

fn record_issued_snapshot_from_rpc_response(registry: &Mutex<IssuedSnapshotRegistry>, resp: &Value) {
    if resp.get("error").is_some() {
        return;
    }
    let Some(result) = resp.get("result") else {
        return;
    };
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return;
    }
    if let Some(structured) = result.get("structuredContent") {
        record_issued_snapshot_from_value(registry, structured);
        return;
    }
    if let Some(text) = result.pointer("/content/0/text").and_then(Value::as_str)
        && let Ok(parsed) = serde_json::from_str::<Value>(text)
    {
        record_issued_snapshot_from_value(registry, &parsed);
    }
}

fn verify_and_consume_issued_snapshot(
    registry: &Mutex<IssuedSnapshotRegistry>,
    snapshot: &RollbackSnapshot,
) -> Result<RollbackSnapshot, JsonRpcError> {
    let mut guard = registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.verify_and_consume(snapshot)
}

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "chrome2rust-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const LEGACY_TOOL_NAMES: &[&str] = &[
    "chrome2rust_profiles",
    "chrome2rust_sniff",
    "chrome2rust_cache_list",
    "chrome2rust_cache_inspect",
    "chrome2rust_cache_extract",
    "chrome2rust_analyze",
    "chrome2rust_report",
    "chrome2rust_custody",
];

struct BrowserTableAction {
    tool_id: &'static str,
    description: &'static str,
    schema: TableSchema,
    default_path: Option<PathBuf>,
    policy: PolicyMode,
}

impl ActionCommand for BrowserTableAction {
    fn command_id(&self) -> &'static str {
        self.tool_id
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        let col_ids: Vec<Value> = self
            .schema
            .columns
            .iter()
            .map(|c| Value::String(c.id.clone()))
            .collect();
        let mut props = Map::new();
        props.insert(
            "path".to_string(),
            json!({
                "type": "string",
                "description": "Optional path to browser profile, cache directory, or multi-browser container (auto-discovers local browsers when omitted)"
            }),
        );
        props.insert(
            "filter".to_string(),
            json!({
                "description": "Filter expression string (tabular query syntax) or structured FilterExpr object"
            }),
        );
        props.insert(
            "sort".to_string(),
            json!({
                "type": ["string", "array"],
                "description": "Sort spec string (e.g. 'visit_time:desc') or array [{ column, direction }]",
                "items": {
                    "type": "object",
                    "properties": {
                        "column": { "type": "string", "enum": col_ids },
                        "direction": { "type": "string", "enum": ["asc", "desc"] }
                    },
                    "required": ["column"]
                }
            }),
        );
        props.insert(
            "columns".to_string(),
            json!({
                "type": "array",
                "description": "Optional projected column IDs",
                "items": { "type": "string", "enum": col_ids }
            }),
        );
        props.insert(
            "offset".to_string(),
            json!({ "type": "integer", "minimum": 0, "default": 0 }),
        );
        props.insert("limit".to_string(), json!({ "type": "integer", "minimum": 1 }));
        props.insert(
            "browser".to_string(),
            json!({ "type": "string", "description": "Optional browser filter (chrome, edge, brave, opera, firefox, safari)" }),
        );
        if self.tool_id == "chrome2rust_search_queries" {
            props.insert(
                "engine".to_string(),
                json!({ "type": "string", "description": "Optional search engine filter (Google, Bing, DuckDuckGo, Yahoo, Yandex, Baidu, YouTube, Brave Search)" }),
            );
        }
        if self.tool_id == "chrome2rust_carve_images" || self.tool_id == "chrome2rust_carve_video" {
            props.insert(
                "extract_dir".to_string(),
                json!({
                    "type": "string",
                    "description": "Optional output directory to write carved media files (requires --allow-mutating and confirm_destructive=true)"
                }),
            );
            props.insert(
                "confirm_destructive".to_string(),
                json!({
                    "type": "boolean",
                    "description": "Must be true when extract_dir is set under AllowMutating policy"
                }),
            );
        }
        if self.tool_id == "chrome2rust_carve_images" {
            props.insert(
                "min_size".to_string(),
                json!({ "type": "integer", "minimum": 0, "description": "Minimum image payload size in bytes" }),
            );
        }

        json!({
            "type": "object",
            "properties": Value::Object(props),
            "additionalProperties": false
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let target_path = args
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| self.default_path.clone());

        let browser_filter = match args.get("browser").and_then(Value::as_str) {
            Some(b) if !b.trim().is_empty() => Some(
                UnifiedBrowserKind::from_filter(b)
                    .ok_or_else(|| McpToolError::InvalidParams(format!("unknown browser filter '{b}'")))?,
            ),
            _ => None,
        };

        let mut dry_run_planned_extract_dir: Option<String> = None;
        let mut live_extract_dir: Option<PathBuf> = None;
        let provider: Arc<dyn TableProvider> = match self.tool_id {
            "chrome2rust_unified_history" => Arc::new(UnifiedHistoryTableProvider::with_options(UnifiedQueryOptions {
                paths: target_path.into_iter().collect(),
                browser_filter,
                ..Default::default()
            })),
            "chrome2rust_unified_downloads" => {
                Arc::new(UnifiedDownloadsTableProvider::with_options(UnifiedQueryOptions {
                    paths: target_path.into_iter().collect(),
                    browser_filter,
                    ..Default::default()
                }))
            }
            "chrome2rust_unified_addons" => Arc::new(UnifiedAddonsTableProvider::with_options(UnifiedQueryOptions {
                paths: target_path.into_iter().collect(),
                browser_filter,
                ..Default::default()
            })),
            "chrome2rust_unified_bookmarks" => {
                Arc::new(UnifiedBookmarksTableProvider::with_options(UnifiedQueryOptions {
                    paths: target_path.into_iter().collect(),
                    browser_filter,
                    ..Default::default()
                }))
            }
            "chrome2rust_unified_autofill" => {
                Arc::new(UnifiedAutofillTableProvider::with_options(UnifiedQueryOptions {
                    paths: target_path.into_iter().collect(),
                    browser_filter,
                    ..Default::default()
                }))
            }
            "chrome2rust_search_queries" => {
                let engine_filter = args
                    .get("engine")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                Arc::new(SearchQueriesTableProvider::with_options(
                    UnifiedQueryOptions {
                        paths: target_path.into_iter().collect(),
                        browser_filter,
                        ..Default::default()
                    },
                    engine_filter,
                ))
            }
            "chrome2rust_carve_images" => {
                let (extract_dir, planned_dir) = resolve_carve_extract_dir(self.policy, args, dry_run)?;
                dry_run_planned_extract_dir = planned_dir;
                live_extract_dir = extract_dir.clone();
                let min_size = args
                    .get("min_size")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok());
                Arc::new(ImageCarveTableProvider::with_options(
                    target_path.into_iter().collect(),
                    extract_dir,
                    min_size,
                ))
            }
            "chrome2rust_carve_video" => {
                let (extract_dir, planned_dir) = resolve_carve_extract_dir(self.policy, args, dry_run)?;
                dry_run_planned_extract_dir = planned_dir;
                live_extract_dir = extract_dir.clone();
                Arc::new(VideoCarveTableProvider::with_options(
                    target_path.into_iter().collect(),
                    extract_dir,
                ))
            }
            _ => build_browser_tool_provider_by_id(self.tool_id, target_path.as_deref())
                .ok_or_else(|| McpToolError::NotFound(self.tool_id.to_string()))?,
        };

        let carve_pre_state = live_extract_dir.as_deref().map(snapshot_dir_files_before);
        let query = parse_mcp_table_query(&self.schema, args)?;
        let data = provider.query(&query)?;
        let mut payload = serialize_table_data(&data);
        if let (Some(planned_dir), Some(obj)) = (dry_run_planned_extract_dir, payload.as_object_mut()) {
            obj.insert("dry_run".to_string(), Value::Bool(true));
            obj.insert("applied".to_string(), Value::Bool(false));
            obj.insert("planned_extract_dir".to_string(), Value::String(planned_dir.clone()));
            let dir_existed = Path::new(&planned_dir).exists();
            let snapshot = RollbackSnapshot::new(
                self.tool_id,
                &planned_dir,
                json!({
                    "extract_dir": planned_dir,
                    "dir_existed": dir_existed,
                    "dry_run_preview": true,
                    "files": [],
                }),
                "Remove newly carved files from extract_dir",
                true,
            );
            obj.insert(
                "rollback_snapshot".to_string(),
                serde_json::to_value(snapshot).map_err(McpToolError::Serialization)?,
            );
        } else if let (Some(dir), Some((dir_existed, pre_files)), Some(obj)) =
            (live_extract_dir, carve_pre_state, payload.as_object_mut())
        {
            let snapshot = build_carve_rollback_snapshot(self.tool_id, &dir, dir_existed, &pre_files);
            obj.insert(
                "rollback_snapshot".to_string(),
                serde_json::to_value(snapshot).map_err(McpToolError::Serialization)?,
            );
        }
        Ok(payload)
    }

    fn supports_rollback(&self) -> bool {
        matches!(self.tool_id, "chrome2rust_carve_images" | "chrome2rust_carve_video")
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        if !self.supports_rollback() {
            return Err(McpToolError::ExecutionFailed(format!(
                "action '{}' does not implement automated rollback",
                self.command_id()
            )));
        }
        if snapshot.action != self.command_id() {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot action '{}' does not match '{}'",
                snapshot.action,
                self.command_id()
            )));
        }
        if !snapshot.restorable {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot '{}' for '{}' is marked non-restorable",
                snapshot.snapshot_id, snapshot.action
            )));
        }
        let files = snapshot
            .before_state
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| McpToolError::InvalidParams("carve snapshot missing 'files' array".to_string()))?;
        let extract_dir = snapshot.before_state.get("extract_dir").and_then(Value::as_str);
        let dir_existed = snapshot
            .before_state
            .get("dir_existed")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        if dry_run {
            let mut to_delete = Vec::new();
            let mut to_restore = Vec::new();
            for item in files {
                let path = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpToolError::InvalidParams("file entry missing 'path'".to_string()))?;
                if item.get("existed_before").and_then(Value::as_bool).unwrap_or(false) {
                    to_restore.push(path.to_string());
                } else {
                    to_delete.push(path.to_string());
                }
            }
            return Ok(json!({
                "rolled_back": false,
                "dry_run": true,
                "action": self.command_id(),
                "files_to_delete": to_delete,
                "files_to_restore": to_restore,
            }));
        }

        let (deleted_files, restored_files) =
            apply_file_entries_rollback(files).map_err(McpToolError::ExecutionFailed)?;
        if let Some(dir) = extract_dir
            && !dir_existed
        {
            let _ = std::fs::remove_dir(Path::new(dir));
        }
        Ok(json!({
            "rolled_back": true,
            "dry_run": false,
            "action": self.command_id(),
            "deleted_files": deleted_files,
            "restored_files": restored_files,
        }))
    }
}

fn resolve_carve_extract_dir(
    policy: PolicyMode,
    args: &Value,
    dry_run: bool,
) -> Result<(Option<PathBuf>, Option<String>), McpToolError> {
    match args.get("extract_dir") {
        None | Some(Value::Null) => Ok((None, None)),
        Some(Value::String(s)) if s.trim().is_empty() => Ok((None, None)),
        Some(Value::String(s)) => match policy {
            PolicyMode::ReadOnlyOnly => Err(McpToolError::PolicyDenied(
                "extract_dir writes carved files to disk and is denied under ReadOnlyOnly policy".into(),
            )),
            PolicyMode::DryRunOnly => {
                if dry_run {
                    Ok((None, Some(s.clone())))
                } else {
                    Err(McpToolError::PolicyDenied(
                        "extract_dir requires dry_run=true under DryRunOnly policy".into(),
                    ))
                }
            }
            PolicyMode::AllowMutating => {
                if dry_run {
                    return Ok((None, Some(s.clone())));
                }
                if !args
                    .get("confirm_destructive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    return Err(McpToolError::PolicyDenied(
                        "extract_dir requires confirm_destructive=true under AllowMutating policy".into(),
                    ));
                }
                Ok((Some(PathBuf::from(s)), None))
            }
        },
        Some(_) => Err(McpToolError::InvalidParams(
            "'extract_dir' must be a string path".into(),
        )),
    }
}

fn parse_mcp_table_query(schema: &TableSchema, args: &Value) -> Result<TableQuery, McpToolError> {
    let obj = match args {
        Value::Null => return Ok(TableQuery::default()),
        Value::Object(m) => m,
        _ => return Err(McpToolError::InvalidParams("arguments must be a JSON object".into())),
    };

    let filter = match obj.get("filter") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(GuapQuery::parse_filter(s)?),
        Some(other) => {
            let expr: FilterExpr = serde_json::from_value(other.clone())
                .map_err(|e| McpToolError::InvalidParams(format!("invalid filter object: {e}")))?;
            Some(expr)
        }
    };

    let sort = match obj.get("sort") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(spec)) => {
            let parsed = GuapQuery::parse_sort(spec)?;
            let mut resolved = Vec::with_capacity(parsed.len());
            for (col, dir) in parsed {
                let idx = schema
                    .column_index(&col)
                    .ok_or_else(|| McpToolError::InvalidParams(format!("invalid sort column '{col}'")))?;
                resolved.push((idx, dir));
            }
            resolved
        }
        Some(Value::Array(items)) => {
            let mut resolved = Vec::with_capacity(items.len());
            for item in items {
                let item_obj = item
                    .as_object()
                    .ok_or_else(|| McpToolError::InvalidParams("sort entries must be objects".into()))?;
                let col = item_obj
                    .get("column")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpToolError::InvalidParams("sort entry missing 'column'".into()))?;
                let idx = schema
                    .column_index(col)
                    .ok_or_else(|| McpToolError::InvalidParams(format!("invalid sort column '{col}'")))?;
                let dir = match item_obj.get("direction").and_then(Value::as_str) {
                    None | Some("asc") | Some("ASC") => SortDirection::Asc,
                    Some("desc") | Some("DESC") => SortDirection::Desc,
                    Some(other) => {
                        return Err(McpToolError::InvalidParams(format!("invalid sort direction '{other}'")));
                    }
                };
                resolved.push((idx, dir));
            }
            resolved
        }
        Some(_) => return Err(McpToolError::InvalidParams("'sort' must be an array or string".into())),
    };

    let columns = match obj.get("columns") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut cols = Vec::with_capacity(arr.len());
            for item in arr {
                let c = item
                    .as_str()
                    .ok_or_else(|| McpToolError::InvalidParams("'columns' items must be strings".into()))?;
                cols.push(c.to_string());
            }
            Some(cols)
        }
        Some(_) => return Err(McpToolError::InvalidParams("'columns' must be an array".into())),
    };

    let offset = match obj.get("offset") {
        None | Some(Value::Null) => 0usize,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| McpToolError::InvalidParams("'offset' must be a non-negative integer".into()))?,
    };

    let limit = match obj.get("limit") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| McpToolError::InvalidParams("'limit' must be a positive integer".into()))?;
            Some(n)
        }
    };

    Ok(TableQuery {
        filter,
        sort,
        columns,
        offset,
        limit,
    })
}

fn serialize_table_data(data: &TableData) -> Value {
    let rows: Vec<Value> = data
        .rows
        .iter()
        .map(|row| {
            let mut row_obj = Map::with_capacity(data.schema.columns.len() + 2);
            row_obj.insert("row_id".to_string(), json!(row.id));
            for (idx, col) in data.schema.columns.iter().enumerate() {
                let val = row.cells.get(idx).map(|c| c.to_json_value()).unwrap_or(Value::Null);
                row_obj.insert(col.id.clone(), val);
            }
            if let Some(detail) = &row.detail_json {
                row_obj.insert("detail_json".to_string(), detail.clone());
            }
            Value::Object(row_obj)
        })
        .collect();

    json!({
        "tool_id": data.schema.tool_id,
        "title": data.schema.title,
        "total_rows": data.total_rows,
        "returned_rows": rows.len(),
        "columns": data.schema.columns,
        "rows": rows,
    })
}

/// Builds the `guap-mcp` server registry containing all 21 browser tools under `PolicyMode::ReadOnlyOnly`.
pub fn build_guap_registry(default_path: Option<&Path>) -> McpServerRegistry {
    build_guap_registry_with_policy(default_path, PolicyMode::ReadOnlyOnly)
}

/// Builds the `guap-mcp` server registry containing all 21 browser tools under an explicit `PolicyMode`.
pub fn build_guap_registry_with_policy(default_path: Option<&Path>, policy: PolicyMode) -> McpServerRegistry {
    let mut registry = McpServerRegistry::new(policy).with_server_info(SERVER_NAME, SERVER_VERSION);
    for provider in build_browser_tool_providers(default_path) {
        registry.register_action(Arc::new(BrowserTableAction {
            tool_id: provider.tool_id(),
            description: provider.description(),
            schema: provider.schema(),
            default_path: default_path.map(|p| p.to_path_buf()),
            policy,
        }));
    }
    registry
}

pub fn get_legacy_tools_manifest() -> Value {
    json!([
        {
            "name": "chrome2rust_profiles",
            "description": "Discover local Chromium-family browsers, User Data directories, profiles, and HTTP caches.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "chrome2rust_sniff",
            "description": "Inspect file magic headers, container structures, missing/mismatched extensions, or directory layout to identify Chrome artifacts and cached payloads.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to file or directory" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chrome2rust_cache_list",
            "description": "Scan Simple Cache / Blockfile entries matching filters and return structured JSON metadata.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to Cache_Data, Profile, or User Data folder" },
                    "url": { "type": "string", "description": "Case-insensitive URL substring filter" },
                    "content_type": { "type": "string", "description": "MIME Content-Type substring filter" },
                    "filter": { "type": "string", "description": "Quick search across URL, server, IP, site, response" },
                    "no_zero_length": { "type": "boolean", "description": "Exclude zero-byte items" },
                    "hashes": { "type": "boolean", "description": "Compute SHA-256 payload digests" },
                    "limit": { "type": "integer", "description": "Maximum entries to return (default 100)" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chrome2rust_cache_inspect",
            "description": "Inspect headers, TLS/ALPN info, X.509 certificates, SHA-256 digest, and optional UTF-8 payload preview of a cached resource.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to *_0 file or cache/profile directory" },
                    "url": { "type": "string", "description": "Optional URL substring when path is a directory" },
                    "preview": { "type": "boolean", "description": "Include UTF-8 text preview when text-like" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chrome2rust_cache_extract",
            "description": "Extract cached payloads from Chrome cache into an output directory with decompression, extension recovery, and timestamp preservation. Writes to disk; requires --allow-mutating and confirm_destructive=true.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Source Cache_Data, Profile, or User Data folder" },
                    "output_dir": { "type": "string", "description": "Destination directory for extracted files" },
                    "url": { "type": "string", "description": "Optional URL substring filter" },
                    "content_type": { "type": "string", "description": "Optional Content-Type substring filter" },
                    "website_dirs": { "type": "boolean", "description": "Reconstruct host/path directory tree" },
                    "prefer_detected_ext": { "type": "boolean", "description": "Replace existing mismatched extension with payload-detected extension" },
                    "dry_run": { "type": "boolean", "description": "Preview extraction plan without writing files" },
                    "confirm_destructive": { "type": "boolean", "description": "Must be true to write extracted files under AllowMutating policy" }
                },
                "required": ["path", "output_dir"]
            }
        },
        {
            "name": "chrome2rust_analyze",
            "description": "Run comprehensive read-only forensic analysis across Chrome User Data artifacts (history, downloads, cookies, logins, extensions, sessions, storage, findings, timeline).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to User Data root, Profile directory, or Cache directory" },
                    "decrypt": { "type": "boolean", "description": "Enable optional best-effort decryption (Cookies / Login Data)" },
                    "hashes": { "type": "boolean", "description": "Compute SHA-256 digests for cached payloads" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "chrome2rust_report",
            "description": "Generate standalone HTML, JSON, Markdown, or bundled forensic reports from a Chrome User Data directory. Writes to disk; requires --allow-mutating and confirm_destructive=true.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to Chrome User Data or Profile folder" },
                    "output": { "type": "string", "description": "Output file path or folder when format is 'all'" },
                    "format": { "type": "string", "description": "Report format: html, json, markdown, or all" },
                    "decrypt": { "type": "boolean", "description": "Enable optional best-effort decryption" },
                    "dry_run": { "type": "boolean", "description": "Preview report plan without writing files" },
                    "confirm_destructive": { "type": "boolean", "description": "Must be true to write report files under AllowMutating policy" }
                },
                "required": ["path", "output"]
            }
        },
        {
            "name": "chrome2rust_custody",
            "description": "Compute deterministic SHA-256 hashes and balanced Merkle root over artifacts in a Chrome User Data directory.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to Chrome artifact file or User Data folder" },
                    "output_manifest": { "type": "string", "description": "Optional CSV or JSON output path to persist custody manifest (requires --allow-mutating + confirm_destructive=true)" },
                    "dry_run": { "type": "boolean", "description": "Preview manifest persistence without writing files" },
                    "confirm_destructive": { "type": "boolean", "description": "Must be true when output_manifest is set under AllowMutating policy" }
                },
                "required": ["path"]
            }
        }
    ])
}

pub fn get_tools_manifest() -> Value {
    let mut tools = get_legacy_tools_manifest().as_array().cloned().unwrap_or_default();
    if let Some(new_tools) = build_guap_registry(None).list_tools().as_array() {
        tools.extend(new_tools.iter().cloned());
    }
    Value::Array(tools)
}

pub fn call_tool(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "chrome2rust_profiles" => {
            let browsers = discover_local_browsers();
            serde_json::to_value(browsers).map_err(|e| e.to_string())
        }
        "chrome2rust_sniff" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let path = Path::new(p_str);
            if !path.exists() {
                return Err(format!("Path does not exist: {p_str}"));
            }
            let mut insp = ArtifactSniffer::inspect_path(path);
            if insp.artifact_format == ArtifactFormat::SimpleCacheEntryFile && insp.detected_mime.is_none() {
                let parent = path.parent().unwrap_or_else(|| Path::new("."));
                if let Ok(Some(entry)) = parse_simple_entry_file(path, parent, &CacheScanOptions::default()) {
                    insp.detected_mime = entry.detected_content_type.or(entry.content_type);
                    insp.suggested_extension = entry.detected_extension;
                    insp.file_signature = entry.file_signature;
                    insp.extension_mismatch = entry.mime_mismatch;
                }
            }
            let resolved = resolve_target_path(path);
            Ok(json!({
                "path": p_str,
                "format": format!("{:?}", insp.artifact_format),
                "format_name": insp.artifact_format_name,
                "detected_mime": insp.detected_mime,
                "suggested_extension": insp.suggested_extension,
                "file_signature": insp.file_signature,
                "detection_source": insp.detection_source,
                "current_extension": insp.current_extension,
                "missing_extension": insp.missing_extension,
                "extension_mismatch": insp.extension_mismatch,
                "suggested_filename": insp.suggested_filename,
                "target_kind": resolved.kind,
                "profiles_found": resolved.profile_dirs.len(),
                "cache_dirs_found": resolved.cache_dirs.len(),
            }))
        }
        "chrome2rust_cache_list" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let target = resolve_target_path(Path::new(p_str));
            let dirs = if target.cache_dirs.is_empty() {
                vec![PathBuf::from(p_str)]
            } else {
                target.cache_dirs
            };
            let opts = CacheScanOptions {
                include_zero_length: !args["no_zero_length"].as_bool().unwrap_or(false),
                url_filter: args["url"].as_str().map(str::to_string),
                content_type_filter: args["content_type"].as_str().map(str::to_string),
                quick_filter: args["filter"].as_str().map(str::to_string),
                compute_hashes: args["hashes"].as_bool().unwrap_or(false),
                ..Default::default()
            };
            let (mut entries, warnings) = load_cache_from_paths(&dirs, &opts);
            sort_cache_entries(&mut entries, CacheSortField::LastAccessed, true, None);
            let limit = args["limit"]
                .as_u64()
                .map_or(100, |n| usize::try_from(n).unwrap_or(usize::MAX));
            let total = entries.len();
            entries.truncate(limit);
            Ok(json!({
                "total_matched": total,
                "returned": entries.len(),
                "warnings": warnings,
                "entries": entries,
            }))
        }
        "chrome2rust_cache_inspect" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let path = Path::new(p_str);
            let entry = if path.is_file() {
                let parent = path.parent().unwrap_or_else(|| Path::new("."));
                let opts = CacheScanOptions {
                    compute_hashes: true,
                    ..Default::default()
                };
                parse_simple_entry_file(path, parent, &opts)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("Not a valid Simple Cache entry: {p_str}"))?
            } else {
                let target = resolve_target_path(path);
                let dirs = if target.cache_dirs.is_empty() {
                    vec![path.to_path_buf()]
                } else {
                    target.cache_dirs
                };
                let opts = CacheScanOptions {
                    quick_filter: args["url"].as_str().map(str::to_string),
                    compute_hashes: true,
                    ..Default::default()
                };
                let (mut entries, _) = load_cache_from_paths(&dirs, &opts);
                if entries.is_empty() {
                    return Err("No matching cache entry found".to_string());
                }
                entries.remove(0)
            };
            let preview_text = if args["preview"].as_bool().unwrap_or(false) {
                entry.read_decompressed_payload().ok().and_then(|bytes| {
                    let prefix = &bytes[..bytes.len().min(4096)];
                    let valid_len = match std::str::from_utf8(prefix) {
                        Ok(_) => prefix.len(),
                        Err(e) if e.error_len().is_none() => e.valid_up_to(),
                        Err(_) => return None,
                    };
                    if valid_len == 0 && !prefix.is_empty() {
                        return None;
                    }
                    std::str::from_utf8(&prefix[..valid_len]).ok().map(str::to_string)
                })
            } else {
                None
            };
            Ok(json!({
                "entry": entry,
                "preview_text": preview_text,
            }))
        }
        "chrome2rust_cache_extract" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let out_str = args["output_dir"]
                .as_str()
                .ok_or("Missing required string 'output_dir'")?;
            let target = resolve_target_path(Path::new(p_str));
            let dirs = if target.cache_dirs.is_empty() {
                vec![PathBuf::from(p_str)]
            } else {
                target.cache_dirs
            };
            let scan_opts = CacheScanOptions {
                url_filter: args["url"].as_str().map(str::to_string),
                content_type_filter: args["content_type"].as_str().map(str::to_string),
                ..Default::default()
            };
            let (entries, _) = load_cache_from_paths(&dirs, &scan_opts);
            let refs: Vec<_> = entries.iter().collect();
            let ext_opts = ExtractOptions {
                output_dir: PathBuf::from(out_str),
                filename_mode: ExtractFilenameMode::BasedOnUrl,
                use_website_dir_structure: args["website_dirs"].as_bool().unwrap_or(false),
                update_modified_time: true,
                new_name_if_exist: true,
                decompress: true,
                prefer_detected_extension: args["prefer_detected_ext"].as_bool().unwrap_or(false),
            };
            let dir_existed = Path::new(out_str).exists();
            let (summary, created_files) =
                extract_cache_entries_tracked(&refs, &ext_opts).map_err(|e| e.to_string())?;
            let created_strs: Vec<String> = created_files.iter().map(|p| p.display().to_string()).collect();
            let snapshot = RollbackSnapshot::new(
                "chrome2rust_cache_extract",
                out_str,
                json!({
                    "output_dir": out_str,
                    "output_dir_existed": dir_existed,
                    "dry_run_preview": false,
                    "created_files": created_strs,
                }),
                "Remove newly extracted cache files and empty created directories",
                true,
            );
            let mut val = serde_json::to_value(summary).map_err(|e| e.to_string())?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "rollback_snapshot".to_string(),
                    serde_json::to_value(snapshot).map_err(|e| e.to_string())?,
                );
            }
            Ok(val)
        }
        "chrome2rust_analyze" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let decrypt = args["decrypt"].as_bool().unwrap_or(false);
            let hashes = args["hashes"].as_bool().unwrap_or(false);
            let opts = AnalysisOptions {
                cache_options: CacheScanOptions {
                    compute_hashes: hashes,
                    ..Default::default()
                },
                crypto_options: if decrypt {
                    CryptoOptions::best_effort()
                } else {
                    CryptoOptions::metadata_only()
                },
                extra_cache_dirs: Vec::new(),
                include_timeline: true,
            };
            let report = analyze_user_data(Path::new(p_str), &opts);
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "chrome2rust_report" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let out_str = args["output"].as_str().ok_or("Missing required string 'output'")?;
            let fmt_str = args["format"].as_str().unwrap_or("html");
            let format = ReportFormat::from_name(fmt_str)?;
            let decrypt = args["decrypt"].as_bool().unwrap_or(false);
            let opts = AnalysisOptions {
                cache_options: CacheScanOptions {
                    compute_hashes: true,
                    ..Default::default()
                },
                crypto_options: if decrypt {
                    CryptoOptions::best_effort()
                } else {
                    CryptoOptions::metadata_only()
                },
                extra_cache_dirs: Vec::new(),
                include_timeline: true,
            };
            let report = analyze_user_data(Path::new(p_str), &opts);
            let snapshot = build_report_rollback_snapshot(out_str, format, false);
            let written = write_report(&report, Path::new(out_str), format).map_err(|e| e.to_string())?;
            Ok(json!({
                "status": "success",
                "files_written": written,
                "summary": report.summary,
                "findings_count": report.findings.len(),
                "rollback_snapshot": snapshot,
            }))
        }
        "chrome2rust_custody" => {
            let p_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let manifest = generate_custody_manifest(Path::new(p_str)).map_err(|e| e.to_string())?;
            let out_opt = args
                .get("output_manifest")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let snapshot = out_opt.map(|out| build_custody_rollback_snapshot(out, false));
            if let Some(out) = out_opt {
                write_custody_manifest(&manifest, Path::new(out)).map_err(|e| e.to_string())?;
            }
            let mut val = serde_json::to_value(manifest).map_err(|e| e.to_string())?;
            if let (Some(snap), Some(obj)) = (snapshot, val.as_object_mut()) {
                obj.insert(
                    "rollback_snapshot".to_string(),
                    serde_json::to_value(snap).map_err(|e| e.to_string())?,
                );
            }
            Ok(val)
        }
        other => build_guap_registry(None).dispatch(other, args).map_err(|e| e.message),
    }
}

fn ensure_legacy_schema_properties(schema: &mut Value, is_mutating: bool) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    let props = obj.entry("properties").or_insert_with(|| Value::Object(Map::new()));
    let Some(props_map) = props.as_object_mut() else {
        return;
    };
    props_map.entry("dry_run").or_insert_with(|| {
        json!({
            "type": "boolean",
            "description": "Preview action without applying changes"
        })
    });
    if is_mutating {
        props_map.entry("confirm_destructive").or_insert_with(|| {
            json!({
                "type": "boolean",
                "description": "Must be true to permit mutating or destructive execution"
            })
        });
    }
}

fn legacy_tool_schema(tool_name: &str, is_mutating: bool) -> Option<Value> {
    let manifest = get_legacy_tools_manifest();
    let arr = manifest.as_array()?;
    let mut schema = arr
        .iter()
        .find(|t| t["name"].as_str() == Some(tool_name))?
        .get("inputSchema")?
        .clone();
    ensure_legacy_schema_properties(&mut schema, is_mutating);
    Some(schema)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid hex byte length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).map_err(|e| format!("invalid hex string: {e}"))?;
        let val = u8::from_str_radix(s, 16).map_err(|e| format!("invalid hex byte '{s}': {e}"))?;
        out.push(val);
    }
    Ok(out)
}

fn read_prior_bytes_hex(path: &Path) -> (Option<String>, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (None, true);
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() || meta.len() > MAX_ROLLBACK_FILE_BYTES as u64 {
        return (None, true);
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    apply_open_no_symlink(&mut open_opts);
    let Ok(file) = open_opts.open(path) else {
        return (None, true);
    };
    let Ok(open_meta) = file.metadata() else {
        return (None, true);
    };
    if is_symlink_or_reparse(&open_meta)
        || !open_meta.file_type().is_file()
        || !same_file_identity(&meta, &open_meta)
        || open_meta.len() > MAX_ROLLBACK_FILE_BYTES as u64
    {
        return (None, true);
    }
    let mut bytes = Vec::new();
    if file
        .take((MAX_ROLLBACK_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_ROLLBACK_FILE_BYTES
    {
        return (None, true);
    }
    (Some(encode_hex_lower(&bytes)), false)
}

fn capture_path_state(path: &Path, include_bytes: bool) -> (Value, bool) {
    match fs::symlink_metadata(path) {
        Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() => {
            let (hex, non_restorable) = if include_bytes {
                read_prior_bytes_hex(path)
            } else {
                (None, true)
            };
            (
                json!({
                    "path": path.display().to_string(),
                    "existed_before": true,
                    "prior_bytes_hex": hex,
                }),
                non_restorable,
            )
        }
        Ok(_) => (
            json!({
                "path": path.display().to_string(),
                "existed_before": true,
                "prior_bytes_hex": Value::Null,
            }),
            true,
        ),
        Err(_) => (
            json!({
                "path": path.display().to_string(),
                "existed_before": false,
                "prior_bytes_hex": Value::Null,
            }),
            false,
        ),
    }
}

fn apply_file_entries_rollback(files: &[Value]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut deleted = Vec::new();
    let mut restored = Vec::new();
    for item in files {
        let path_str = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "rollback file entry missing 'path'".to_string())?;
        let existed_before = item.get("existed_before").and_then(Value::as_bool).unwrap_or(false);
        let path = Path::new(path_str);
        if existed_before {
            let hex = item
                .get("prior_bytes_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing prior_bytes_hex for pre-existing file '{path_str}'"))?;
            let bytes = decode_hex(hex)?;
            write_bytes_atomic_no_symlink(path, &bytes)?;
            restored.push(path_str.to_string());
        } else if let Ok(meta) = fs::symlink_metadata(path) {
            if is_symlink_or_reparse(&meta) || meta.file_type().is_file() {
                fs::remove_file(path).map_err(|e| format!("failed removing created file '{path_str}': {e}"))?;
                deleted.push(path_str.to_string());
            } else {
                return Err(format!(
                    "refusing to remove non-regular path '{path_str}' during rollback"
                ));
            }
        }
    }
    Ok((deleted, restored))
}

fn prune_empty_dirs_under(root: &Path, remove_root_if_empty: bool) {
    if !root.is_dir() {
        return;
    }
    let mut dirs = Vec::new();
    collect_subdirs_postorder(root, &mut dirs);
    for d in dirs {
        let _ = std::fs::remove_dir(&d);
    }
    if remove_root_if_empty {
        let _ = std::fs::remove_dir(root);
    }
}

fn collect_subdirs_postorder(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_subdirs_postorder(&path, out);
            out.push(path);
        }
    }
}

fn snapshot_dir_files_before(dir: &Path) -> (bool, BTreeMap<PathBuf, Option<Vec<u8>>>) {
    let dir_existed = dir.exists();
    let mut map = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let bytes = match std::fs::metadata(&p) {
                    Ok(m) if m.len() <= MAX_ROLLBACK_FILE_BYTES as u64 => std::fs::read(&p).ok(),
                    _ => None,
                };
                map.insert(p, bytes);
            }
        }
    }
    (dir_existed, map)
}

fn build_carve_rollback_snapshot(
    tool_id: &str,
    dir: &Path,
    dir_existed: bool,
    pre_files: &BTreeMap<PathBuf, Option<Vec<u8>>>,
) -> RollbackSnapshot {
    let mut files = Vec::new();
    let mut any_too_large = false;
    if let Ok(entries) = std::fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        paths.sort();
        for p in paths {
            match pre_files.get(&p) {
                None => {
                    files.push(json!({
                        "path": p.display().to_string(),
                        "existed_before": false,
                        "prior_bytes_hex": Value::Null,
                    }));
                }
                Some(Some(prior_bytes)) => {
                    let changed = std::fs::read(&p).map(|now| now != *prior_bytes).unwrap_or(true);
                    if changed {
                        files.push(json!({
                            "path": p.display().to_string(),
                            "existed_before": true,
                            "prior_bytes_hex": encode_hex_lower(prior_bytes),
                        }));
                    }
                }
                Some(None) => {
                    // Pre-existing file exceeded 4 MiB; assume untouched unless we can't verify
                    any_too_large = true;
                }
            }
        }
    }
    RollbackSnapshot::new(
        tool_id,
        dir.display().to_string(),
        json!({
            "extract_dir": dir.display().to_string(),
            "dir_existed": dir_existed,
            "dry_run_preview": false,
            "files": files,
        }),
        "Remove newly carved files from extract_dir",
        !any_too_large,
    )
}

fn collect_missing_parent_dirs(paths: &[PathBuf]) -> Vec<String> {
    let mut missing = BTreeSet::new();
    for p in paths {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            let mut cur = parent;
            while !cur.as_os_str().is_empty() && !cur.exists() {
                missing.insert(cur.display().to_string());
                match cur.parent() {
                    Some(next) if next != cur => cur = next,
                    _ => break,
                }
            }
        }
    }
    let mut list: Vec<String> = missing.into_iter().collect();
    list.sort_by_key(|b| std::cmp::Reverse(b.len()));
    list
}

fn planned_report_output_paths(output: &Path, format: ReportFormat) -> Vec<PathBuf> {
    match format {
        ReportFormat::All => {
            let (dir, stem) = if output.is_dir() || output.extension().is_none() {
                (output.to_path_buf(), "forensic_report".to_string())
            } else {
                let parent = output
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                let stem = output
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "forensic_report".to_string());
                (parent, stem)
            };
            vec![
                dir.join(format!("{stem}.html")),
                dir.join(format!("{stem}.json")),
                dir.join(format!("{stem}.md")),
            ]
        }
        single => {
            let default_name = match single {
                ReportFormat::Html => "forensic_report.html",
                ReportFormat::Json => "forensic_report.json",
                ReportFormat::Markdown => "forensic_report.md",
                ReportFormat::All => unreachable!(),
            };
            let dest = if output.is_dir() {
                output.join(default_name)
            } else {
                output.to_path_buf()
            };
            vec![dest]
        }
    }
}

fn build_report_rollback_snapshot(out_str: &str, format: ReportFormat, dry_run_preview: bool) -> RollbackSnapshot {
    let paths = planned_report_output_paths(Path::new(out_str), format);
    let missing_dirs = collect_missing_parent_dirs(&paths);
    let mut files = Vec::with_capacity(paths.len());
    let mut any_non_restorable = false;
    for p in &paths {
        let (snap, non_restorable) = capture_path_state(p, !dry_run_preview);
        if non_restorable {
            any_non_restorable = true;
        }
        files.push(snap);
    }
    let hint = if dry_run_preview && any_non_restorable {
        "Dry-run preview omitted prior file contents for pre-existing target(s)"
    } else {
        "Remove newly written report files and restore any overwritten files"
    };
    RollbackSnapshot::new(
        "chrome2rust_report",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": files,
            "missing_dirs": missing_dirs,
        }),
        hint,
        !any_non_restorable,
    )
}

fn build_custody_rollback_snapshot(out_str: &str, dry_run_preview: bool) -> RollbackSnapshot {
    let out_path = Path::new(out_str);
    let missing_dirs = collect_missing_parent_dirs(&[out_path.to_path_buf()]);
    let (file_snap, non_restorable) = capture_path_state(out_path, !dry_run_preview);
    let hint = if dry_run_preview && non_restorable {
        "Dry-run preview omitted prior file contents for pre-existing manifest target"
    } else {
        "Remove newly written custody manifest or restore overwritten manifest"
    };
    RollbackSnapshot::new(
        "chrome2rust_custody",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": [file_snap],
            "missing_dirs": missing_dirs,
        }),
        hint,
        !non_restorable,
    )
}

fn parse_optional_bool_param(obj: &Map<String, Value>, field: &str) -> Result<bool, JsonRpcError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(JsonRpcError::invalid_params(format!("'{field}' must be a boolean"))),
    }
}

fn rollback_legacy_tool(snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, JsonRpcError> {
    match snapshot.action.as_str() {
        "chrome2rust_cache_extract" => {
            let out_dir = snapshot
                .before_state
                .get("output_dir")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonRpcError::invalid_params("cache_extract snapshot missing 'output_dir'"))?;
            let out_dir_existed = snapshot
                .before_state
                .get("output_dir_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let created_files = snapshot
                .before_state
                .get("created_files")
                .and_then(Value::as_array)
                .ok_or_else(|| JsonRpcError::invalid_params("cache_extract snapshot missing 'created_files'"))?;
            let mut file_paths = Vec::with_capacity(created_files.len());
            for item in created_files {
                let s = item
                    .as_str()
                    .ok_or_else(|| JsonRpcError::invalid_params("created_files entries must be strings"))?;
                file_paths.push(s.to_string());
            }
            if dry_run {
                return Ok(json!({
                    "rolled_back": false,
                    "dry_run": true,
                    "action": "chrome2rust_cache_extract",
                    "output_dir": out_dir,
                    "files_to_delete": file_paths,
                }));
            }
            let mut deleted = Vec::new();
            for p_str in &file_paths {
                let p = Path::new(p_str);
                if let Ok(meta) = fs::symlink_metadata(p) {
                    if is_symlink_or_reparse(&meta) || meta.file_type().is_file() {
                        fs::remove_file(p)
                            .map_err(|e| JsonRpcError::internal_error(format!("failed removing '{p_str}': {e}")))?;
                        deleted.push(p_str.clone());
                    } else {
                        return Err(JsonRpcError::internal_error(format!(
                            "refusing to remove non-regular path '{p_str}' during rollback"
                        )));
                    }
                }
            }
            prune_empty_dirs_under(Path::new(out_dir), !out_dir_existed);
            Ok(json!({
                "rolled_back": true,
                "dry_run": false,
                "action": "chrome2rust_cache_extract",
                "output_dir": out_dir,
                "deleted_files": deleted,
            }))
        }
        "chrome2rust_report" | "chrome2rust_custody" => {
            let files = snapshot
                .before_state
                .get("files")
                .and_then(Value::as_array)
                .ok_or_else(|| JsonRpcError::invalid_params("snapshot missing 'files' array"))?;
            if dry_run {
                let mut to_delete = Vec::new();
                let mut to_restore = Vec::new();
                for item in files {
                    let path = item
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| JsonRpcError::invalid_params("file entry missing 'path'"))?;
                    if item.get("existed_before").and_then(Value::as_bool).unwrap_or(false) {
                        to_restore.push(path.to_string());
                    } else {
                        to_delete.push(path.to_string());
                    }
                }
                return Ok(json!({
                    "rolled_back": false,
                    "dry_run": true,
                    "action": snapshot.action,
                    "files_to_delete": to_delete,
                    "files_to_restore": to_restore,
                }));
            }
            let (deleted_files, restored_files) =
                apply_file_entries_rollback(files).map_err(JsonRpcError::internal_error)?;
            if let Some(missing_dirs) = snapshot.before_state.get("missing_dirs").and_then(Value::as_array) {
                for d in missing_dirs.iter().filter_map(Value::as_str) {
                    let _ = std::fs::remove_dir(Path::new(d));
                }
            }
            Ok(json!({
                "rolled_back": true,
                "dry_run": false,
                "action": snapshot.action,
                "deleted_files": deleted_files,
                "restored_files": restored_files,
            }))
        }
        other => Err(JsonRpcError::internal_error(format!(
            "action '{other}' does not implement automated rollback"
        ))),
    }
}

fn is_legacy_disk_write(tool_name: &str, args: &Value) -> bool {
    match tool_name {
        "chrome2rust_cache_extract" | "chrome2rust_report" => true,
        "chrome2rust_custody" => args
            .get("output_manifest")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty()),
        _ => false,
    }
}

fn enforce_legacy_policy(tool_name: &str, args: &Value, policy: PolicyMode) -> Result<(), Value> {
    if !is_legacy_disk_write(tool_name, args) {
        return Ok(());
    }
    let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    match policy {
        PolicyMode::ReadOnlyOnly => Err(json!({
            "code": -32003,
            "message": format!("SAFETY REFUSAL: tool '{tool_name}' writes files to disk and is blocked under ReadOnlyOnly policy")
        })),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires dry_run=true under DryRunOnly policy")
                }))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if args
                .get("confirm_destructive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires confirm_destructive=true under AllowMutating policy")
                }))
            }
        }
    }
}

fn has_non_empty_string_arg(args: &Value, key: &str) -> bool {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

fn enforce_conditional_carve_policy(tool_name: &str, args: &Value, policy: PolicyMode) -> Result<(), Value> {
    if !matches!(tool_name, "chrome2rust_carve_images" | "chrome2rust_carve_video") {
        return Ok(());
    }
    if !has_non_empty_string_arg(args, "extract_dir") {
        return Ok(());
    }
    let dry_run = args.get("dry_run").and_then(Value::as_bool) == Some(true);
    match policy {
        PolicyMode::ReadOnlyOnly => Err(json!({
            "code": -32003,
            "message": "extract_dir writes carved files to disk and is denied under ReadOnlyOnly policy"
        })),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": "extract_dir requires dry_run=true under DryRunOnly policy"
                }))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if args.get("confirm_destructive").and_then(Value::as_bool) == Some(true) {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": "extract_dir requires confirm_destructive=true under AllowMutating policy"
                }))
            }
        }
    }
}

pub fn handle_jsonrpc_request(req: &Value) -> Option<Value> {
    handle_jsonrpc_request_with_policy(req, PolicyMode::ReadOnlyOnly)
}

pub fn handle_jsonrpc_request_with_policy(req: &Value, policy: PolicyMode) -> Option<Value> {
    handle_jsonrpc_request_with_registry(req, policy, issued_snapshots_store())
}

fn handle_jsonrpc_request_with_registry(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
) -> Option<Value> {
    handle_jsonrpc_request_with_registry_and_roots(req, policy, registry, &[])
}

fn handle_jsonrpc_request_with_registry_and_roots(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
    protected_roots: &[PathBuf],
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    debug!(method, "Received MCP JSON-RPC request");

    match method {
        m if m.starts_with("notifications/") => None,
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "experimental": {
                        "guapRollback": true
                    }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": get_tools_manifest()
            }
        })),
        "guap/rollback" => {
            let req_id = id?;
            let err_resp = |err: JsonRpcError| {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": err,
                }))
            };
            if policy == PolicyMode::ReadOnlyOnly {
                return err_resp(JsonRpcError::policy_denied(
                    "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly policy",
                ));
            }
            if policy == PolicyMode::DryRunOnly
                && req
                    .get("params")
                    .and_then(|p| p.get("dry_run"))
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return err_resp(JsonRpcError::policy_denied(
                    "SAFETY REFUSAL: guap/rollback requires dry_run=true under DryRunOnly policy",
                ));
            }
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return err_resp(JsonRpcError::invalid_params("guap/rollback requires a 'params' object"));
            };
            let Some(snapshot_val) = params.get("snapshot") else {
                return err_resp(JsonRpcError::invalid_params("guap/rollback requires 'params.snapshot'"));
            };
            let snapshot: RollbackSnapshot = match serde_json::from_value(snapshot_val.clone()) {
                Ok(s) => s,
                Err(e) => {
                    return err_resp(JsonRpcError::invalid_params(format!("invalid rollback snapshot: {e}")));
                }
            };
            if snapshot.action.trim().is_empty() {
                return err_resp(JsonRpcError::invalid_params(
                    "rollback snapshot 'action' must not be empty",
                ));
            }
            if !snapshot.restorable {
                return err_resp(JsonRpcError::invalid_params(format!(
                    "rollback snapshot '{}' for action '{}' is marked non-restorable",
                    snapshot.snapshot_id, snapshot.action
                )));
            }
            let dry_run = match parse_optional_bool_param(params, "dry_run") {
                Ok(b) => b,
                Err(e) => return err_resp(e),
            };

            if LEGACY_TOOL_NAMES.contains(&snapshot.action.as_str()) {
                match policy {
                    PolicyMode::ReadOnlyOnly => {
                        return err_resp(JsonRpcError::policy_denied(
                            "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly policy",
                        ));
                    }
                    PolicyMode::DryRunOnly => {
                        if !dry_run {
                            return err_resp(JsonRpcError::policy_denied(format!(
                                "SAFETY REFUSAL: guap/rollback for '{}' requires dry_run=true under DryRunOnly policy",
                                snapshot.action
                            )));
                        }
                    }
                    PolicyMode::AllowMutating => {
                        if !dry_run {
                            let confirmed = match parse_optional_bool_param(params, "confirm_destructive") {
                                Ok(b) => b,
                                Err(e) => return err_resp(e),
                            };
                            if !confirmed {
                                return err_resp(JsonRpcError::policy_denied(format!(
                                    "SAFETY REFUSAL: guap/rollback for '{}' requires confirm_destructive=true under AllowMutating policy",
                                    snapshot.action
                                )));
                            }
                        }
                    }
                }
                if !dry_run
                    && matches!(
                        snapshot.action.as_str(),
                        "chrome2rust_cache_extract" | "chrome2rust_report" | "chrome2rust_custody"
                    )
                    && let Err(err) = verify_and_consume_issued_snapshot(registry, &snapshot)
                {
                    return err_resp(err);
                }
                match rollback_legacy_tool(&snapshot, dry_run) {
                    Ok(val) => {
                        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{ "type": "text", "text": pretty }],
                                "structuredContent": val,
                                "isError": false
                            }
                        }))
                    }
                    Err(err) => err_resp(err),
                }
            } else {
                let reg = build_guap_registry_with_policy(None, policy);
                if !dry_run
                    && matches!(
                        snapshot.action.as_str(),
                        "chrome2rust_carve_images" | "chrome2rust_carve_video"
                    )
                {
                    if policy == PolicyMode::AllowMutating {
                        let confirmed = match parse_optional_bool_param(params, "confirm_destructive") {
                            Ok(b) => b,
                            Err(e) => return err_resp(e),
                        };
                        if !confirmed {
                            return err_resp(JsonRpcError::policy_denied(format!(
                                "SAFETY REFUSAL: guap/rollback for '{}' requires confirm_destructive=true under AllowMutating policy",
                                snapshot.action
                            )));
                        }
                    }
                    let verified = match verify_and_consume_issued_snapshot(registry, &snapshot) {
                        Ok(v) => v,
                        Err(e) => return err_resp(e),
                    };
                    reg.register_issued_snapshot(verified);
                }
                reg.handle_jsonrpc_request(req)
            }
        }
        "tools/call" => {
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: params must be a JSON object"
                        }
                    })
                });
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: missing tool 'name'"
                        }
                    })
                });
            };
            if LEGACY_TOOL_NAMES.contains(&tool_name) {
                let raw_args = params.get("arguments");
                if let Some(a) = raw_args
                    && !a.is_object()
                    && !a.is_null()
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32602,
                                "message": "Invalid params: arguments must be a JSON object"
                            }
                        })
                    });
                }
                let default_args = json!({});
                let args = raw_args.filter(|a| a.is_object()).unwrap_or(&default_args);
                if let Err(err_obj) = enforce_legacy_policy(tool_name, args, policy) {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                if !protected_roots.is_empty()
                    && args.get("dry_run").and_then(Value::as_bool) != Some(true)
                    && let Err(err_obj) = validate_write_targets_against_roots(
                        args,
                        &["output_dir", "output", "output_manifest", "export_path", "extract_dir"],
                        protected_roots,
                    )
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                let is_mutating = is_legacy_disk_write(tool_name, args);
                if let Some(schema) = legacy_tool_schema(tool_name, is_mutating)
                    && let Err(err) = validate_against_schema(&schema, args)
                {
                    let rpc_err = JsonRpcError::from(err);
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": rpc_err
                        })
                    });
                }
                let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
                let call_res = if dry_run && is_mutating {
                    let mut preview_args = args.clone();
                    if let Some(obj) = preview_args.as_object_mut() {
                        obj.remove("confirm_destructive");
                    }
                    let snapshot = match tool_name {
                        "chrome2rust_cache_extract" => {
                            let out_str = preview_args["output_dir"].as_str().unwrap_or("");
                            let dir_existed = Path::new(out_str).exists();
                            Some(RollbackSnapshot::new(
                                "chrome2rust_cache_extract",
                                out_str,
                                json!({
                                    "output_dir": out_str,
                                    "output_dir_existed": dir_existed,
                                    "dry_run_preview": true,
                                    "created_files": [],
                                }),
                                "Remove newly extracted cache files and empty created directories",
                                true,
                            ))
                        }
                        "chrome2rust_report" => {
                            let out_str = preview_args["output"].as_str().unwrap_or("");
                            let fmt_str = preview_args["format"].as_str().unwrap_or("html");
                            let format = ReportFormat::from_name(fmt_str).unwrap_or(ReportFormat::Html);
                            Some(build_report_rollback_snapshot(out_str, format, true))
                        }
                        "chrome2rust_custody" => preview_args
                            .get("output_manifest")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|out| build_custody_rollback_snapshot(out, true)),
                        _ => None,
                    };
                    let mut preview = json!({
                        "dry_run": true,
                        "tool": tool_name,
                        "applied": false,
                        "arguments": preview_args
                    });
                    if let (Some(snap), Some(obj)) = (snapshot, preview.as_object_mut()) {
                        obj.insert(
                            "rollback_snapshot".to_string(),
                            serde_json::to_value(snap).unwrap_or(Value::Null),
                        );
                    }
                    Ok(preview)
                } else {
                    call_tool(tool_name, args)
                };
                let (text, is_err) = match call_res {
                    Ok(val) => {
                        if !(dry_run && is_mutating) {
                            record_issued_snapshot_from_value(registry, &val);
                        }
                        (serde_json::to_string_pretty(&val).unwrap_or_default(), false)
                    }
                    Err(msg) => (msg, true),
                };
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_err
                    }
                }))
            } else {
                if let Some(args) = params.get("arguments").filter(|v| v.is_object()) {
                    if let Err(err_obj) = enforce_conditional_carve_policy(tool_name, args, policy) {
                        return id.map(|req_id| {
                            json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": err_obj
                            })
                        });
                    }
                    if !protected_roots.is_empty()
                        && args.get("dry_run").and_then(Value::as_bool) != Some(true)
                        && let Err(err_obj) = validate_write_targets_against_roots(
                            args,
                            &["extract_dir", "export_path", "output_dir", "output"],
                            protected_roots,
                        )
                    {
                        return id.map(|req_id| {
                            json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": err_obj
                            })
                        });
                    }
                }
                let reg_dry_run = params
                    .get("arguments")
                    .and_then(|a| a.get("dry_run"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let resp = build_guap_registry_with_policy(None, policy)
                    .with_protected_roots(protected_roots.to_vec())
                    .handle_jsonrpc_request(req);
                if !reg_dry_run && let Some(ref r) = resp {
                    record_issued_snapshot_from_rpc_response(registry, r);
                }
                resp
            }
        }
        _ => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            })
        }),
    }
}

enum BoundedLine {
    Eof,
    TooLong,
    Line(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !exceeded {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..pos];
            if !exceeded {
                if buf.len() + chunk.len() > max_bytes {
                    exceeded = true;
                    buf = Vec::new();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(pos + 1);
            break;
        } else {
            let len = available.len();
            if !exceeded {
                if buf.len() + len > max_bytes {
                    exceeded = true;
                    buf = Vec::new();
                } else {
                    buf.extend_from_slice(available);
                }
            }
            reader.consume(len);
        }
    }
    if exceeded {
        return Ok(BoundedLine::TooLong);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    let line = String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(line))
}

#[cfg(test)]
fn serve_reader_writer_with_limit<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    policy: PolicyMode,
    max_line_bytes: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    serve_reader_writer_with_limit_and_registry(reader, writer, policy, max_line_bytes, issued_snapshots_store(), &[])
}

fn serve_reader_writer_with_limit_and_registry<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    policy: PolicyMode,
    max_line_bytes: usize,
    registry: &Mutex<IssuedSnapshotRegistry>,
    protected_roots: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        let line = match read_bounded_line(&mut reader, max_line_bytes) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": JsonRpcError::invalid_request(format!(
                        "JSON-RPC request line exceeds maximum allowed length of {max_line_bytes} bytes"
                    ))
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
            Err(e) => {
                error!(error = %e, "Failed reading MCP stdin line");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => {
                if let Some(resp) =
                    handle_jsonrpc_request_with_registry_and_roots(&req, policy, registry, protected_roots)
                {
                    let out = serde_json::to_string(&resp)?;
                    writeln!(writer, "{out}")?;
                    writer.flush()?;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

pub fn run_stdio_server() -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_rollback_dir(PolicyMode::ReadOnlyOnly, None)
}

pub fn run_stdio_server_with_policy(policy: PolicyMode) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_rollback_dir(policy, None)
}

pub fn run_stdio_server_with_policy_and_rollback_dir(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_options(policy, rollback_dir, &[])
}

pub fn run_stdio_server_with_policy_and_options(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
    protected_roots: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    let registry = match rollback_dir {
        Some(dir) => Mutex::new(IssuedSnapshotRegistry::with_dir(dir)?),
        None => Mutex::new(IssuedSnapshotRegistry::default()),
    };
    info!(
        server = SERVER_NAME,
        version = SERVER_VERSION,
        ?policy,
        rollback_dir = ?rollback_dir,
        protected_root_count = protected_roots.len(),
        "Starting chrome2rust MCP stdio server"
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve_reader_writer_with_limit_and_registry(
        stdin.lock(),
        stdout.lock(),
        policy,
        MAX_JSONRPC_LINE_BYTES,
        &registry,
        protected_roots,
    )
}

#[cfg(test)]
mod tests;
