# `chrome2rust-mcp`

Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` server exposing **chrome2rust** browser cache inspection, Google Chrome `User Data` forensics, multi-browser `TableProvider` queries, and media carving to AI agents and automation tools.

## Security Policy Modes
- **Default (`ReadOnlyOnly`)**: All **27 read-only tools** execute freely. Disk-writing tools (`chrome2rust_cache_extract`, `chrome2rust_report`) and optional file-writing parameters (`chrome2rust_custody` with `output_manifest`; `chrome2rust_carve_images` / `chrome2rust_carve_video` with `extract_dir`) fail closed with JSON-RPC error `-32003` (`SAFETY REFUSAL`) **before** `-32602` schema validation.
- **`--dry-run-only` (`DryRunOnly`)**: Permits `dry_run: true` previews while denying live disk writes (`-32003`). Overrides `--allow-mutating`.
- **`--allow-mutating` (`AllowMutating`)**: Permits disk writes only when `confirm_destructive: true` is passed. Supports `guap/rollback` compensating restores (`capabilities.experimental.guapRollback = true`) from server-issued `RollbackSnapshot` payloads.

## Exposed Tools (29 Total: 27 Read-Only + 2 Mutating)

### Core Chromium Tools (8)
- `chrome2rust_profiles` — Discover local Chromium-family browser profiles and cache directories.
- `chrome2rust_sniff` — Identify artifact format (`User Data`, Profile, Simple Cache, Blockfile, SQLite DB, SNSS, LevelDB).
- `chrome2rust_cache_list` — Scan, filter, sort, and summarize cached HTTP resources.
- `chrome2rust_cache_inspect` — Inspect HTTP response headers, TLS/ALPN metadata, X.509 cert chains, and payload preview.
- `chrome2rust_cache_extract` *(mutating)* — Extract decompressed payloads with optional website directory reconstruction.
- `chrome2rust_analyze` — Analyze a Google Chrome `User Data` or profile directory (history, downloads, cookies, logins, extensions, sessions, storage, timeline, findings).
- `chrome2rust_report` *(mutating)* — Generate offline HTML, JSON, Markdown, or bundled forensic reports.
- `chrome2rust_custody` *(optional `output_manifest` policy-gated)* — Compute deterministic SHA-256 Merkle root and file-level chain-of-custody manifest.

### Multi-Browser, Unified & Media-Carving Tools (21 Read-Only)
- **Firefox**: `chrome2rust_fx_cache`, `chrome2rust_fx_history`, `chrome2rust_fx_cookies`, `chrome2rust_fx_bookmarks`, `chrome2rust_fx_downloads`, `chrome2rust_fx_formhistory`, `chrome2rust_fx_addons`, `chrome2rust_fx_sessions`
- **Opera & Safari**: `chrome2rust_opera_cache`, `chrome2rust_opera_history`, `chrome2rust_safari_cache`, `chrome2rust_safari_history`, `chrome2rust_safari_bookmarks`
- **Unified & Media**: `chrome2rust_unified_history`, `chrome2rust_unified_downloads`, `chrome2rust_unified_addons`, `chrome2rust_unified_bookmarks`, `chrome2rust_unified_autofill`, `chrome2rust_search_queries`, `chrome2rust_carve_images` *(optional `extract_dir` policy-gated)*, `chrome2rust_carve_video` *(optional `extract_dir` policy-gated)*

## Usage
```bash
# Run via main CLI (ReadOnlyOnly default)
chrome2rust mcp

# Print JSON tool schemas (all 29 tools)
chrome2rust mcp --tools

# Or run standalone binary with explicit policy mode
chrome2rust-mcp
chrome2rust-mcp --dry-run-only
chrome2rust-mcp --allow-mutating
```
