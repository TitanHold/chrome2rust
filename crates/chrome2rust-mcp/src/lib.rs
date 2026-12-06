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
    ActionCommand, ActionRiskLevel, JsonRpcError, McpServerRegistry, McpToolError, RollbackSnapshot,
    validate_against_schema,
};
use guap_table::{FilterExpr, GuapQuery, SortDirection, TableData, TableProvider, TableQuery, TableSchema};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, error, info};

const MAX_ROLLBACK_FILE_BYTES: usize = 4 * 1024 * 1024;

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
            let limit = args["limit"].as_u64().unwrap_or(100) as usize;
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
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_ROLLBACK_FILE_BYTES as u64 => (None, true),
        Ok(_) => match std::fs::read(path) {
            Ok(bytes) => (Some(encode_hex_lower(&bytes)), false),
            Err(_) => (None, true),
        },
        Err(_) => (None, true),
    }
}

fn capture_path_state(path: &Path) -> (Value, bool) {
    if path.is_file() {
        let (hex, too_large) = read_prior_bytes_hex(path);
        (
            json!({
                "path": path.display().to_string(),
                "existed_before": true,
                "prior_bytes_hex": hex,
            }),
            too_large,
        )
    } else {
        (
            json!({
                "path": path.display().to_string(),
                "existed_before": false,
                "prior_bytes_hex": Value::Null,
            }),
            false,
        )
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
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating parent directory for '{path_str}': {e}"))?;
            }
            std::fs::write(path, bytes).map_err(|e| format!("failed restoring '{path_str}': {e}"))?;
            restored.push(path_str.to_string());
        } else if path.exists() {
            std::fs::remove_file(path).map_err(|e| format!("failed removing created file '{path_str}': {e}"))?;
            deleted.push(path_str.to_string());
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
    let mut any_too_large = false;
    for p in &paths {
        let (snap, too_large) = capture_path_state(p);
        if too_large {
            any_too_large = true;
        }
        files.push(snap);
    }
    RollbackSnapshot::new(
        "chrome2rust_report",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": files,
            "missing_dirs": missing_dirs,
        }),
        "Remove newly written report files and restore any overwritten files",
        !any_too_large,
    )
}

fn build_custody_rollback_snapshot(out_str: &str, dry_run_preview: bool) -> RollbackSnapshot {
    let out_path = Path::new(out_str);
    let missing_dirs = collect_missing_parent_dirs(&[out_path.to_path_buf()]);
    let (file_snap, too_large) = capture_path_state(out_path);
    RollbackSnapshot::new(
        "chrome2rust_custody",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": [file_snap],
            "missing_dirs": missing_dirs,
        }),
        "Remove newly written custody manifest or restore overwritten manifest",
        !too_large,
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
                if p.exists() {
                    std::fs::remove_file(p)
                        .map_err(|e| JsonRpcError::internal_error(format!("failed removing '{p_str}': {e}")))?;
                    deleted.push(p_str.clone());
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
                build_guap_registry_with_policy(None, policy).handle_jsonrpc_request(req)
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
                    Ok(val) => (serde_json::to_string_pretty(&val).unwrap_or_default(), false),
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
                if let Some(args) = params.get("arguments").filter(|v| v.is_object())
                    && let Err(err_obj) = enforce_conditional_carve_policy(tool_name, args, policy)
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                build_guap_registry_with_policy(None, policy).handle_jsonrpc_request(req)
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

pub fn run_stdio_server() -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy(PolicyMode::ReadOnlyOnly)
}

pub fn run_stdio_server_with_policy(policy: PolicyMode) -> Result<(), Box<dyn std::error::Error>> {
    info!(
        server = SERVER_NAME,
        version = SERVER_VERSION,
        ?policy,
        "Starting chrome2rust MCP stdio server"
    );
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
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
                if let Some(resp) = handle_jsonrpc_request_with_policy(&req, policy) {
                    let out = serde_json::to_string(&resp)?;
                    writeln!(stdout, "{out}")?;
                    stdout.flush()?;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(stdout, "{}", serde_json::to_string(&err_resp)?)?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_mcp_manifest_and_custody_dispatch() {
        let tools = get_tools_manifest();
        let arr = tools.as_array().unwrap();
        assert!(arr.len() >= 7);

        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("Last Version"), "156.0.8078.79\n").unwrap();
        std::fs::write(dir.path().join("Local State"), r#"{"profile":{"info_cache":{}}}"#).unwrap();

        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_sniff",
                "arguments": { "path": dir.path().to_string_lossy() }
            }
        });
        let resp = handle_jsonrpc_request(&rpc).unwrap();
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["result"]["isError"], false);

        let custody = call_tool("chrome2rust_custody", &json!({ "path": dir.path().to_string_lossy() })).unwrap();
        assert_eq!(custody["artifact_count"], 2);
        assert_eq!(custody["merkle_root_sha256"].as_str().unwrap().len(), 64);

        // Verify extensionless file sniffing and prefer_detected_ext tool schema
        let webp_blob = dir.path().join("asset_blob");
        std::fs::write(&webp_blob, b"RIFF\x20\x00\x00\x00WEBPVP8 \x14\x00\x00\x00DATA").unwrap();
        let sn = call_tool("chrome2rust_sniff", &json!({ "path": webp_blob.to_string_lossy() })).unwrap();
        assert_eq!(sn["detected_mime"], "image/webp");
        assert_eq!(sn["suggested_extension"], "webp");
        assert_eq!(sn["missing_extension"], true);
        assert_eq!(sn["suggested_filename"], "asset_blob.webp");

        let extract_schema = arr.iter().find(|t| t["name"] == "chrome2rust_cache_extract").unwrap();
        assert!(extract_schema["inputSchema"]["properties"]["prefer_detected_ext"].is_object());

        // Verify UTF-8 multi-byte boundary at byte 4096 still returns preview_text
        let entry_path = dir.path().join("utf8_4096_0");
        let key = b"https://example.org/utf8";
        let mut payload = vec![b'a'; 4095];
        payload.extend_from_slice("€tail".as_bytes()); // 3-byte Euro sign straddles byte 4096
        let s0 = b"HTTP/1.1 200 OK\0Content-Type: text/plain; charset=utf-8\0\0";
        let mut s0_pickle = Vec::new();
        let h_aligned = s0.len().div_ceil(4) * 4;
        let plen = 4 + 8 + 8 + 4 + h_aligned;
        s0_pickle.extend_from_slice(&(plen as u32).to_le_bytes());
        s0_pickle.extend_from_slice(&3u32.to_le_bytes());
        s0_pickle.extend_from_slice(&0i64.to_le_bytes());
        s0_pickle.extend_from_slice(&0i64.to_le_bytes());
        s0_pickle.extend_from_slice(&(s0.len() as u32).to_le_bytes());
        s0_pickle.extend_from_slice(s0);
        s0_pickle.resize(s0_pickle.len() + (h_aligned - s0.len()), 0);
        let mut raw = Vec::new();
        raw.extend_from_slice(&0xfcfb_6d1b_a772_5c30u64.to_le_bytes());
        raw.extend_from_slice(&5u32.to_le_bytes());
        raw.extend_from_slice(&(key.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(key);
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(&0xf4fa_6f45_970d_41d8u64.to_le_bytes());
        raw.extend_from_slice(&[0u8; 16]);
        raw.extend_from_slice(&s0_pickle);
        raw.extend_from_slice(&0xf4fa_6f45_970d_41d8u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&(s0_pickle.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&entry_path, raw).unwrap();

        let inspected = call_tool(
            "chrome2rust_cache_inspect",
            &json!({ "path": entry_path.to_string_lossy(), "preview": true }),
        )
        .unwrap();
        assert_eq!(inspected["preview_text"].as_str().map(str::len), Some(4095));

        let ping_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "ping"
        }))
        .unwrap();
        assert_eq!(ping_resp["id"], 99);
        assert_eq!(ping_resp["result"], json!({}));

        assert!(
            handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .is_none()
        );
    }

    #[test]
    fn test_mcp_all_29_tools_readonly_policy_and_r4_checks() {
        let manifest = get_tools_manifest();
        let arr = manifest.as_array().unwrap();
        assert_eq!(arr.len(), 29);
        assert!(!arr.iter().any(|t| t["name"] == "chrome2rust_cache_delete"));

        for t in arr {
            let name = t["name"].as_str().unwrap_or("");
            let expected_ro = !matches!(name, "chrome2rust_cache_extract" | "chrome2rust_report");
            assert_eq!(
                t["annotations"]["readOnlyHint"], expected_ro,
                "unexpected readOnlyHint on {name}"
            );
            assert_eq!(t["annotations"]["destructiveHint"], false);
        }

        let bad_args = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 90,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_profiles",
                "arguments": "not_object"
            }
        }))
        .unwrap();
        assert_eq!(bad_args["error"]["code"], -32602);

        let unknown_tool = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "__nonexistent_chrome_tool",
                "arguments": {}
            }
        }))
        .unwrap();
        assert_eq!(unknown_tool["error"]["code"], -32601);

        let new_tools: Vec<_> = arr
            .iter()
            .filter(|t| !LEGACY_TOOL_NAMES.contains(&t["name"].as_str().unwrap_or("")))
            .collect();
        assert_eq!(new_tools.len(), 21);

        // Test JSON-RPC initialize + tools/list + tools/call on new ReadOnly tools
        let init_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }))
        .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let list_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .unwrap();
        assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 29);

        // Synthetic Firefox + Chrome Web Data fixture for R4 over MCP
        let dir = TempDir::new().unwrap();
        let fx = dir.path().join("FirefoxProfile");
        std::fs::create_dir_all(&fx).unwrap();
        let fxc = rusqlite::Connection::open(fx.join("cookies.sqlite")).unwrap();
        fxc.execute_batch(
            "CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER);
             INSERT INTO moz_cookies VALUES (1, 'sid', 'SECRET_MCP_COOKIE_VAL', '.example.com', '/', 1800000000, 1794700800000000, 1794700000000000, 1, 1, 1);",
        )
        .unwrap();

        let ch = dir.path().join("ChromeUD").join("Default");
        std::fs::create_dir_all(&ch).unwrap();
        let wd = rusqlite::Connection::open(ch.join("Web Data")).unwrap();
        wd.execute_batch(
            "CREATE TABLE autofill(name TEXT, value TEXT, value_lower TEXT, date_created INTEGER, date_last_used INTEGER, count INTEGER);
             CREATE TABLE credit_cards(guid TEXT, name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER, origin TEXT, use_count INTEGER, use_date INTEGER, billing_address_id TEXT, nickname TEXT);
             INSERT INTO autofill VALUES ('username', 'alice', 'alice', 1794700000, 1794700800, 2);
             INSERT INTO credit_cards VALUES ('cc1', 'SECRET_MCP_CARDHOLDER', 12, 2029, X'0102', 1794700800, '', 1, 1794700800, '', 'Visa');",
        )
        .unwrap();

        let fx_cookies_call = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_fx_cookies",
                "arguments": { "path": fx.to_string_lossy() }
            }
        }))
        .unwrap();
        let cookies_txt = fx_cookies_call["result"]["content"][0]["text"].as_str().unwrap();
        assert!(cookies_txt.contains(".example.com"));
        assert!(!cookies_txt.contains("SECRET_MCP_COOKIE_VAL"));

        let af_call = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_unified_autofill",
                "arguments": { "path": dir.path().to_string_lossy() }
            }
        }))
        .unwrap();
        let af_txt = af_call["result"]["content"][0]["text"].as_str().unwrap();
        assert!(af_txt.contains("alice"));
        assert!(!af_txt.contains("SECRET_MCP_CARDHOLDER"));

        // B.2: extract_dir must be denied under PolicyMode::ReadOnlyOnly (-32003) and never write to disk
        for carve_tool in ["chrome2rust_carve_images", "chrome2rust_carve_video"] {
            let schema = arr.iter().find(|t| t["name"] == carve_tool).unwrap();
            assert!(schema["inputSchema"]["properties"]["confirm_destructive"].is_object());
            assert!(schema["inputSchema"]["properties"]["dry_run"].is_object());

            let blocked_dir = dir.path().join(format!("blocked_{carve_tool}"));
            let resp = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": carve_tool,
                    "arguments": {
                        "path": dir.path().to_string_lossy(),
                        "extract_dir": blocked_dir.to_string_lossy(),
                        "confirm_destructive": true
                    }
                }
            }))
            .unwrap();
            assert_eq!(
                resp["error"]["code"], -32003,
                "expected PolicyDenied for {carve_tool}: {resp}"
            );
            assert!(!blocked_dir.exists());

            // AllowMutating without confirm_destructive=true still denies with -32003
            let nc_resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 51,
                    "method": "tools/call",
                    "params": {
                        "name": carve_tool,
                        "arguments": {
                            "path": dir.path().to_string_lossy(),
                            "extract_dir": blocked_dir.to_string_lossy()
                        }
                    }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(nc_resp["error"]["code"], -32003);
            assert!(!blocked_dir.exists());

            // DryRunOnly without dry_run=true denies (-32003); with dry_run=true previews without writing
            let dry_denied = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 52,
                    "method": "tools/call",
                    "params": {
                        "name": carve_tool,
                        "arguments": {
                            "path": dir.path().to_string_lossy(),
                            "extract_dir": blocked_dir.to_string_lossy(),
                            "confirm_destructive": true
                        }
                    }
                }),
                PolicyMode::DryRunOnly,
            )
            .unwrap();
            assert_eq!(dry_denied["error"]["code"], -32003);
            assert!(!blocked_dir.exists());

            for policy in [PolicyMode::DryRunOnly, PolicyMode::AllowMutating] {
                let dry_ok = handle_jsonrpc_request_with_policy(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 53,
                        "method": "tools/call",
                        "params": {
                            "name": carve_tool,
                            "arguments": {
                                "path": dir.path().to_string_lossy(),
                                "extract_dir": blocked_dir.to_string_lossy(),
                                "dry_run": true
                            }
                        }
                    }),
                    policy,
                )
                .unwrap();
                assert_eq!(
                    dry_ok["result"]["isError"], false,
                    "dry_run failed for {carve_tool}: {dry_ok}"
                );
                let preview: Value =
                    serde_json::from_str(dry_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
                assert_eq!(preview["dry_run"], true);
                assert_eq!(preview["applied"], false);
                assert!(!blocked_dir.exists());
            }

            // Without extract_dir, read-only invocation succeeds
            let ok_resp = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": carve_tool,
                    "arguments": { "path": dir.path().to_string_lossy() }
                }
            }))
            .unwrap();
            assert_eq!(ok_resp["result"]["isError"], false);
        }

        // Legacy disk-writing tools must also be denied under ReadOnlyOnly (-32003) and never write to disk
        let blocked_extract = dir.path().join("blocked_legacy_extract");
        let blocked_report = dir.path().join("blocked_legacy_report.json");
        let blocked_custody = dir.path().join("blocked_custody.json");
        for (name, args) in [
            (
                "chrome2rust_cache_extract",
                json!({ "path": dir.path().to_string_lossy(), "output_dir": blocked_extract.to_string_lossy(), "confirm_destructive": true }),
            ),
            (
                "chrome2rust_report",
                json!({ "path": dir.path().to_string_lossy(), "output": blocked_report.to_string_lossy(), "format": "json", "confirm_destructive": true }),
            ),
            (
                "chrome2rust_custody",
                json!({ "path": dir.path().to_string_lossy(), "output_manifest": blocked_custody.to_string_lossy(), "confirm_destructive": true }),
            ),
        ] {
            let resp = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 70,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .unwrap();
            assert_eq!(resp["error"]["code"], -32003, "expected -32003 for {name}: {resp}");

            // Under AllowMutating without confirm_destructive, still -32003
            let mut no_confirm = args.clone();
            no_confirm.as_object_mut().unwrap().remove("confirm_destructive");
            let nc_resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 73,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": no_confirm }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(
                nc_resp["error"]["code"], -32003,
                "expected -32003 without confirm for {name}"
            );

            // Under DryRunOnly & AllowMutating with dry_run=true, preview succeeds without writing and strips confirm_destructive
            let mut dry_args = args.clone();
            dry_args.as_object_mut().unwrap().insert("dry_run".into(), json!(true));
            for policy in [PolicyMode::DryRunOnly, PolicyMode::AllowMutating] {
                let dry_resp = handle_jsonrpc_request_with_policy(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 74,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": dry_args }
                    }),
                    policy,
                )
                .unwrap();
                assert_eq!(dry_resp["result"]["isError"], false);
                let payload: Value =
                    serde_json::from_str(dry_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
                assert_eq!(payload["dry_run"], true);
                assert_eq!(payload["applied"], false);
                assert!(payload["arguments"].get("confirm_destructive").is_none());
            }
        }
        assert!(!blocked_extract.exists());
        assert!(!blocked_report.exists());
        assert!(!blocked_custody.exists());

        // chrome2rust_custody without output_manifest (or whitespace-only) remains read-only under ReadOnlyOnly
        for (req_id, args) in [
            (71, json!({ "path": dir.path().to_string_lossy() })),
            (
                75,
                json!({ "path": dir.path().to_string_lossy(), "output_manifest": "   " }),
            ),
        ] {
            let ro_custody = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_custody",
                    "arguments": args
                }
            }))
            .unwrap();
            assert_eq!(ro_custody["result"]["isError"], false);
        }

        // Under AllowMutating + confirm_destructive=true, custody manifest & report writes succeed
        let ok_custody = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 72,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_custody",
                    "arguments": {
                        "path": dir.path().to_string_lossy(),
                        "output_manifest": blocked_custody.to_string_lossy(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(ok_custody["result"]["isError"], false);
        assert!(blocked_custody.is_file());

        let ok_report = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 76,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_report",
                    "arguments": {
                        "path": dir.path().to_string_lossy(),
                        "output": blocked_report.to_string_lossy(),
                        "format": "json",
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(ok_report["result"]["isError"], false);
        assert!(blocked_report.is_file());
    }

    fn parse_tool_text(resp: &Value) -> Value {
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    fn write_simple_cache_entry(dir: &Path, filename: &str, url: &str, content_type: &str, payload: &[u8]) {
        let key = url.as_bytes();
        let headers = format!("HTTP/1.1 200 OK\0Content-Type: {content_type}\0\0");
        let s0 = headers.as_bytes();
        let mut s0_pickle = Vec::new();
        let h_aligned = s0.len().div_ceil(4) * 4;
        let plen = 4 + 8 + 8 + 4 + h_aligned;
        s0_pickle.extend_from_slice(&(plen as u32).to_le_bytes());
        s0_pickle.extend_from_slice(&3u32.to_le_bytes());
        s0_pickle.extend_from_slice(&0i64.to_le_bytes());
        s0_pickle.extend_from_slice(&0i64.to_le_bytes());
        s0_pickle.extend_from_slice(&(s0.len() as u32).to_le_bytes());
        s0_pickle.extend_from_slice(s0);
        s0_pickle.resize(s0_pickle.len() + (h_aligned - s0.len()), 0);

        let mut raw = Vec::new();
        raw.extend_from_slice(&0xfcfb_6d1b_a772_5c30u64.to_le_bytes());
        raw.extend_from_slice(&5u32.to_le_bytes());
        raw.extend_from_slice(&(key.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(key);
        raw.extend_from_slice(payload);
        raw.extend_from_slice(&0xf4fa_6f45_970d_41d8u64.to_le_bytes());
        raw.extend_from_slice(&[0u8; 16]);
        raw.extend_from_slice(&s0_pickle);
        raw.extend_from_slice(&0xf4fa_6f45_970d_41d8u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&(s0_pickle.len() as u32).to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(dir.join(filename), raw).unwrap();
    }

    #[test]
    fn test_phase1c_schema_validation_precedence_sort_and_browser_alignment() {
        let init = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "initialize"
        }))
        .unwrap();
        assert_eq!(init["result"]["capabilities"]["experimental"]["guapRollback"], true);

        let manifest = get_tools_manifest();
        let arr = manifest.as_array().unwrap();
        assert_eq!(arr.len(), 29);
        assert!(!arr.iter().any(|t| t["name"] == "chrome2rust_cache_delete"));

        // Verify BrowserTableAction exposes sort as ["string", "array"] and browser unconditionally
        let fx_cookies_schema = arr.iter().find(|t| t["name"] == "chrome2rust_fx_cookies").unwrap();
        assert_eq!(
            fx_cookies_schema["inputSchema"]["properties"]["sort"]["type"],
            json!(["string", "array"])
        );
        assert!(fx_cookies_schema["inputSchema"]["properties"]["browser"].is_object());

        // Create a Firefox cookie DB and verify string sort, array sort, and browser filter pass schema validation
        let dir = TempDir::new().unwrap();
        let fx = dir.path().join("FirefoxProfile");
        std::fs::create_dir_all(&fx).unwrap();
        let fxc = rusqlite::Connection::open(fx.join("cookies.sqlite")).unwrap();
        fxc.execute_batch(
            "CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER);
             INSERT INTO moz_cookies VALUES (1, 'sid', 'SECRET_VAL', '.example.com', '/', 1800000000, 1794700800000000, 1794700000000000, 1, 1, 1);",
        )
        .unwrap();

        for (req_id, sort_val) in [
            (201, json!("host:asc")),
            (202, json!([{ "column": "host", "direction": "asc" }])),
        ] {
            let resp = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_fx_cookies",
                    "arguments": {
                        "path": fx.to_string_lossy(),
                        "sort": sort_val,
                        "browser": "firefox"
                    }
                }
            }))
            .unwrap();
            assert_eq!(resp["result"]["isError"], false, "sort={sort_val}: {resp}");
            let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!txt.contains("SECRET_VAL"), "R4-BASELINE-CHROME redaction violated");
        }

        // -32003 PolicyDenied must precede -32602 InvalidParams on legacy mutating tools
        let ro_invalid = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_report",
                    "arguments": {}
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_invalid["error"]["code"], -32003);

        let unconfirmed_invalid = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 204,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_report",
                    "arguments": {}
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unconfirmed_invalid["error"]["code"], -32003);

        // dry_run=true preview must NOT bypass schema validation (-32602 when missing required 'output')
        let dry_invalid = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 205,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_report",
                    "arguments": { "path": dir.path().to_string_lossy(), "dry_run": true }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_invalid["error"]["code"], -32602);
    }

    #[test]
    fn test_phase2d_rollback_policy_matrix_and_roundtrips() {
        let dir = TempDir::new().unwrap();
        let profile_dir = dir.path().join("ChromeUD").join("Default");
        let cache_dir = profile_dir.join("Cache").join("Cache_Data");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(
            dir.path().join("ChromeUD").join("Local State"),
            r#"{"profile":{"info_cache":{}}}"#,
        )
        .unwrap();
        std::fs::write(profile_dir.join("Preferences"), r#"{"profile":{"name":"Default"}}"#).unwrap();

        // Synthetic 1x1 PNG + synthetic minimal MP4 ftyp+moov in Simple Cache entries
        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x00IEND\xaeB`\x82";
        write_simple_cache_entry(
            &cache_dir,
            "img_0001_0",
            "https://cdn.example.org/assets/logo.png",
            "image/png",
            png_bytes,
        );

        let mut mp4_bytes = Vec::new();
        mp4_bytes.extend_from_slice(&20u32.to_be_bytes());
        mp4_bytes.extend_from_slice(b"ftypisom");
        mp4_bytes.extend_from_slice(&0u32.to_be_bytes());
        mp4_bytes.extend_from_slice(b"iso2");
        mp4_bytes.extend_from_slice(&28u32.to_be_bytes());
        mp4_bytes.extend_from_slice(b"moov");
        mp4_bytes.extend_from_slice(&20u32.to_be_bytes());
        mp4_bytes.extend_from_slice(b"mvhd");
        mp4_bytes.extend_from_slice(&[0u8; 12]);
        write_simple_cache_entry(
            &cache_dir,
            "vid_0002_0",
            "https://cdn.example.org/video/clip.mp4",
            "video/mp4",
            &mp4_bytes,
        );

        // 1. chrome2rust_cache_extract round-trip rollback + guap/rollback policy matrix
        let extract_out = dir.path().join("extracted_cache");
        let ext_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_cache_extract",
                    "arguments": {
                        "path": cache_dir.to_string_lossy(),
                        "output_dir": extract_out.to_string_lossy(),
                        "website_dirs": true,
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(ext_resp["result"]["isError"], false, "ext_resp: {ext_resp}");
        let ext_payload = parse_tool_text(&ext_resp);
        assert_eq!(ext_payload["extracted_count"], 2);
        let ext_snap = ext_payload["rollback_snapshot"].clone();
        assert_eq!(ext_snap["restorable"], true);
        assert!(extract_out.is_dir());

        // Policy matrix on guap/rollback
        let ro_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 302,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap, "confirm_destructive": true }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_rb["error"]["code"], -32003);

        let dry_mode_live = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 303,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_mode_live["error"]["code"], -32003);

        let dry_mode_dry = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 304,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap, "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_mode_dry["result"]["structuredContent"]["dry_run"], true);
        assert!(extract_out.is_dir());

        let unconfirmed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 305,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unconfirmed_rb["error"]["code"], -32003);

        let mut nr_snap = ext_snap.clone();
        nr_snap["restorable"] = json!(false);

        // Policy gates (-32003) must fire BEFORE params.snapshot / restorable validation (-32602)
        let ro_malformed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3051,
                "method": "guap/rollback",
                "params": { "snapshot": "malformed", "dry_run": "bad" }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_malformed_rb["error"]["code"], -32003);

        let dry_missing_params_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3052,
                "method": "guap/rollback",
                "params": {}
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_missing_params_rb["error"]["code"], -32003);

        let dry_nr_no_flag_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3053,
                "method": "guap/rollback",
                "params": { "snapshot": nr_snap }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_nr_no_flag_rb["error"]["code"], -32003);

        let dry_malformed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3054,
                "method": "guap/rollback",
                "params": { "snapshot": "malformed", "dry_run": "bad" }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_malformed_rb["error"]["code"], -32003);

        let dry_false_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3055,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap, "dry_run": false }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_false_rb["error"]["code"], -32003);

        let dry_missing_snap_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3056,
                "method": "guap/rollback",
                "params": { "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_missing_snap_rb["error"]["code"], -32602);

        let dry_nr_with_flag_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3057,
                "method": "guap/rollback",
                "params": { "snapshot": nr_snap, "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_nr_with_flag_rb["error"]["code"], -32602);

        let nr_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 306,
                "method": "guap/rollback",
                "params": { "snapshot": nr_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(nr_rb["error"]["code"], -32602);

        let unknown_snap = json!({
            "snapshot_id": "rb-unk-1",
            "action": "chrome2rust_nonexistent",
            "target": "t",
            "captured_at_utc": "2026-12-01T00:00:00Z",
            "before_state": {},
            "restore_hint": "none",
            "restorable": true
        });
        let unknown_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 307,
                "method": "guap/rollback",
                "params": { "snapshot": unknown_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unknown_rb["error"]["code"], -32601);

        // Live rollback of cache_extract removes all extracted files and newly created dir
        let ext_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 308,
                "method": "guap/rollback",
                "params": { "snapshot": ext_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(ext_rb["result"]["structuredContent"]["rolled_back"], true);
        assert!(!extract_out.exists(), "extracted_cache directory must be pruned");

        // 2. chrome2rust_report (format="all" + pre-existing file restore) round-trip rollback
        let rep_dir = dir.path().join("reports");
        std::fs::create_dir_all(&rep_dir).unwrap();
        let pre_json = rep_dir.join("case.json");
        std::fs::write(&pre_json, b"{\"prior\":1}").unwrap();
        let rep_stem = rep_dir.join("case.html");

        let rep_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 309,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_report",
                    "arguments": {
                        "path": profile_dir.to_string_lossy(),
                        "output": rep_stem.to_string_lossy(),
                        "format": "all",
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rep_resp["result"]["isError"], false);
        let rep_snap = parse_tool_text(&rep_resp)["rollback_snapshot"].clone();
        assert!(rep_dir.join("case.html").is_file());
        assert!(rep_dir.join("case.md").is_file());

        let rep_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 310,
                "method": "guap/rollback",
                "params": { "snapshot": rep_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rep_rb["result"]["structuredContent"]["rolled_back"], true);
        assert!(!rep_dir.join("case.html").exists());
        assert!(!rep_dir.join("case.md").exists());
        assert_eq!(std::fs::read_to_string(&pre_json).unwrap(), "{\"prior\":1}");

        // 3. chrome2rust_custody round-trip rollback
        let custody_out = dir.path().join("custody_dir").join("manifest.json");
        let custody_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 311,
                "method": "tools/call",
                "params": {
                    "name": "chrome2rust_custody",
                    "arguments": {
                        "path": profile_dir.to_string_lossy(),
                        "output_manifest": custody_out.to_string_lossy(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(custody_resp["result"]["isError"], false);
        let custody_snap = parse_tool_text(&custody_resp)["rollback_snapshot"].clone();
        assert!(custody_out.is_file());

        let custody_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 312,
                "method": "guap/rollback",
                "params": { "snapshot": custody_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(custody_rb["result"]["structuredContent"]["rolled_back"], true);
        assert!(!custody_out.exists());
        assert!(!custody_out.parent().unwrap().exists());

        // 4. chrome2rust_carve_images & chrome2rust_carve_video round-trip rollback
        for (idx, tool_name) in ["chrome2rust_carve_images", "chrome2rust_carve_video"]
            .into_iter()
            .enumerate()
        {
            let carve_dir = dir.path().join(format!("carve_{idx}"));
            let carve_resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 320 + idx as i64 * 10,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": carve_dir.to_string_lossy(),
                            "confirm_destructive": true
                        }
                    }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(carve_resp["result"]["isError"], false, "{tool_name}: {carve_resp}");
            let carve_payload = parse_tool_text(&carve_resp);
            assert!(
                carve_payload["returned_rows"].as_u64().unwrap() >= 1,
                "{tool_name}: {carve_payload}"
            );
            let carve_snap = carve_payload["rollback_snapshot"].clone();
            assert_eq!(carve_snap["restorable"], true);
            assert!(std::fs::read_dir(&carve_dir).unwrap().count() >= 1);

            let rb_dry = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 321 + idx as i64 * 10,
                    "method": "guap/rollback",
                    "params": { "snapshot": carve_snap, "dry_run": true }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(rb_dry["result"]["structuredContent"]["dry_run"], true);

            let rb_live = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 322 + idx as i64 * 10,
                    "method": "guap/rollback",
                    "params": { "snapshot": carve_snap, "confirm_destructive": true }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(rb_live["result"]["structuredContent"]["rolled_back"], true, "{rb_live}");
            assert!(
                !carve_dir.exists(),
                "{tool_name} carve_dir should be removed on rollback"
            );
        }
    }

    #[test]
    fn test_conditional_carve_policy_precedes_schema_validation() {
        let dir = TempDir::new().unwrap();
        let profile_dir = dir.path().join("ChromeUD").join("Default");
        std::fs::create_dir_all(&profile_dir).unwrap();
        let carve_dir = dir.path().join("carve_out");

        for tool_name in ["chrome2rust_carve_images", "chrome2rust_carve_video"] {
            // Under ReadOnlyOnly, extract_dir + invalid schema (sort: 123) must return -32003 BEFORE -32602
            for (req_id, args) in [
                (
                    501,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": carve_dir.to_string_lossy(),
                        "sort": 123
                    }),
                ),
                (
                    502,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": carve_dir.to_string_lossy(),
                        "dry_run": true,
                        "sort": 123
                    }),
                ),
                (
                    503,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": carve_dir.to_string_lossy(),
                        "dry_run": "false",
                        "sort": 123
                    }),
                ),
            ] {
                let resp = handle_jsonrpc_request_with_policy(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": { "name": tool_name, "arguments": args }
                    }),
                    PolicyMode::ReadOnlyOnly,
                )
                .unwrap();
                assert_eq!(resp["error"]["code"], -32003, "{tool_name} id={req_id}: {resp}");
            }

            // Read-only calls without extract_dir (absent, empty, whitespace, or null) still pass ReadOnlyOnly and validate schema (-32602)
            for (req_id, args) in [
                (
                    504,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "sort": 123
                    }),
                ),
                (
                    505,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": "",
                        "sort": 123
                    }),
                ),
                (
                    506,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": "   ",
                        "sort": 123
                    }),
                ),
                (
                    507,
                    json!({
                        "path": profile_dir.to_string_lossy(),
                        "extract_dir": null,
                        "sort": 123
                    }),
                ),
            ] {
                let resp = handle_jsonrpc_request_with_policy(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": { "name": tool_name, "arguments": args }
                    }),
                    PolicyMode::ReadOnlyOnly,
                )
                .unwrap();
                assert_eq!(resp["error"]["code"], -32602, "{tool_name} id={req_id}: {resp}");
            }

            // Valid read-only call with null/empty extract_dir still succeeds under ReadOnlyOnly
            let ro_ok = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 508,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": null
                        }
                    }
                }),
                PolicyMode::ReadOnlyOnly,
            )
            .unwrap();
            assert_eq!(ro_ok["result"]["isError"], false, "{tool_name} ro_ok: {ro_ok}");

            // Under DryRunOnly: without dry_run=true -> -32003 even with sort=123; with dry_run=true -> -32602
            let dry_blocked = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 509,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": carve_dir.to_string_lossy(),
                            "dry_run": "false",
                            "sort": 123
                        }
                    }
                }),
                PolicyMode::DryRunOnly,
            )
            .unwrap();
            assert_eq!(dry_blocked["error"]["code"], -32003);

            let dry_schema_err = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 510,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": carve_dir.to_string_lossy(),
                            "dry_run": true,
                            "sort": 123
                        }
                    }
                }),
                PolicyMode::DryRunOnly,
            )
            .unwrap();
            assert_eq!(dry_schema_err["error"]["code"], -32602);

            // Under AllowMutating: without confirm_destructive=true (or non-bool "false") -> -32003 even with sort=123; with confirm_destructive=true -> -32602
            let allow_blocked = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 511,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": carve_dir.to_string_lossy(),
                            "confirm_destructive": "false",
                            "sort": 123
                        }
                    }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(allow_blocked["error"]["code"], -32003);

            let allow_schema_err = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 512,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "path": profile_dir.to_string_lossy(),
                            "extract_dir": carve_dir.to_string_lossy(),
                            "confirm_destructive": true,
                            "sort": 123
                        }
                    }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(allow_schema_err["error"]["code"], -32602);
        }
    }
}
