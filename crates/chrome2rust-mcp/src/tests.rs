#![allow(clippy::cast_possible_truncation)]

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
#[cfg_attr(miri, ignore = "calls rusqlite C FFI; verified natively")]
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
#[cfg_attr(miri, ignore = "calls rusqlite C FFI; verified natively")]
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

#[test]
fn mcp_live_rollback_rejects_forged_snapshots_for_legacy_and_carve_actions() {
    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();

    for (req_id, action, before_state) in [
        (
            601,
            "chrome2rust_report",
            json!({
                "files": [{
                    "path": victim.display().to_string(),
                    "existed": false
                }]
            }),
        ),
        (
            602,
            "chrome2rust_carve_images",
            json!({
                "extract_dir": tmp.path().display().to_string(),
                "dir_existed": true,
                "created_files": [victim.display().to_string()],
                "overwritten_files": []
            }),
        ),
    ] {
        let forged = RollbackSnapshot::new(action, victim.display().to_string(), before_state, "forged", true);
        let resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "guap/rollback",
                "params": {
                    "snapshot": forged,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32003, "action={action}: {resp}");
        assert!(victim.is_file(), "forged rollback must not delete victim file");
    }
}

#[test]
fn test_dry_run_never_reads_existing_target_file_bytes() {
    let tmp = TempDir::new().unwrap();
    let profile_dir = tmp.path().join("Default");
    std::fs::create_dir_all(&profile_dir).unwrap();

    let report_secret = b"TOP_SECRET_REPORT_BYTES_1234";
    let report_secret_hex = encode_hex_lower(report_secret);
    let existing_report = tmp.path().join("existing.html");
    std::fs::write(&existing_report, report_secret).unwrap();

    let bundle_dir = tmp.path().join("bundle");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let bundle_secret = b"TOP_SECRET_BUNDLE_JSON_9999";
    let bundle_secret_hex = encode_hex_lower(bundle_secret);
    let existing_bundle_json = bundle_dir.join("case.json");
    std::fs::write(&existing_bundle_json, bundle_secret).unwrap();

    let custody_secret = b"TOP_SECRET_CUSTODY_BYTES_5678";
    let custody_secret_hex = encode_hex_lower(custody_secret);
    let existing_custody = tmp.path().join("existing_custody.json");
    std::fs::write(&existing_custody, custody_secret).unwrap();

    // 1. Existing single report target: metadata only, prior_bytes_hex null, restorable false
    let rep_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_report",
                "arguments": {
                    "path": profile_dir.to_string_lossy(),
                    "output": existing_report.to_string_lossy(),
                    "format": "html",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(rep_resp["result"]["isError"], false);
    let rep_text = rep_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!rep_text.contains(&report_secret_hex));
    assert!(!rep_text.contains("TOP_SECRET_REPORT_BYTES_1234"));
    let rep_payload: Value = serde_json::from_str(rep_text).unwrap();
    assert_eq!(rep_payload["rollback_snapshot"]["restorable"], false);
    assert_eq!(
        rep_payload["rollback_snapshot"]["before_state"]["files"][0]["existed_before"],
        true
    );
    assert!(rep_payload["rollback_snapshot"]["before_state"]["files"][0]["prior_bytes_hex"].is_null());

    // 2. format="all" bundle with one pre-existing file: no leak, snapshot non-restorable
    let all_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_report",
                "arguments": {
                    "path": profile_dir.to_string_lossy(),
                    "output": bundle_dir.join("case.html").to_string_lossy(),
                    "format": "all",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(all_resp["result"]["isError"], false);
    let all_text = all_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!all_text.contains(&bundle_secret_hex));
    let all_payload: Value = serde_json::from_str(all_text).unwrap();
    assert_eq!(all_payload["rollback_snapshot"]["restorable"], false);
    let all_files = all_payload["rollback_snapshot"]["before_state"]["files"]
        .as_array()
        .unwrap();
    assert_eq!(all_files.len(), 3);
    for f in all_files {
        assert!(f["prior_bytes_hex"].is_null());
        let is_existing = f["path"].as_str() == Some(&existing_bundle_json.display().to_string());
        assert_eq!(f["existed_before"], is_existing);
    }

    // 3. Existing custody manifest target: metadata only, prior_bytes_hex null, restorable false
    let cust_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 703,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_custody",
                "arguments": {
                    "path": profile_dir.to_string_lossy(),
                    "output_manifest": existing_custody.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(cust_resp["result"]["isError"], false);
    let cust_text = cust_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!cust_text.contains(&custody_secret_hex));
    assert!(!cust_text.contains("TOP_SECRET_CUSTODY_BYTES_5678"));
    let cust_payload: Value = serde_json::from_str(cust_text).unwrap();
    assert_eq!(cust_payload["rollback_snapshot"]["restorable"], false);
    assert_eq!(
        cust_payload["rollback_snapshot"]["before_state"]["files"][0]["existed_before"],
        true
    );
    assert!(cust_payload["rollback_snapshot"]["before_state"]["files"][0]["prior_bytes_hex"].is_null());

    // 4. Non-existent target stays restorable=true with existed_before=false
    let fresh_report = tmp.path().join("fresh.html");
    let fresh_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_report",
                "arguments": {
                    "path": profile_dir.to_string_lossy(),
                    "output": fresh_report.to_string_lossy(),
                    "format": "html",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let fresh_payload = parse_tool_text(&fresh_resp);
    assert_eq!(fresh_payload["rollback_snapshot"]["restorable"], true);
    assert_eq!(
        fresh_payload["rollback_snapshot"]["before_state"]["files"][0]["existed_before"],
        false
    );
    assert!(fresh_payload["rollback_snapshot"]["before_state"]["files"][0]["prior_bytes_hex"].is_null());
}

#[test]
fn test_bounded_stdio_line_reader_rejects_oversized_and_drains() {
    let input = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\"}}\r\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\r\n",
        "x".repeat(256)
    );
    let reader = std::io::BufReader::with_capacity(16, std::io::Cursor::new(input.as_bytes()));
    let mut out_buf = Vec::new();
    serve_reader_writer_with_limit(reader, &mut out_buf, PolicyMode::ReadOnlyOnly, 128).unwrap();

    let out_str = String::from_utf8(out_buf).unwrap();
    let lines: Vec<Value> = out_str.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], json!(null));
    assert_eq!(lines[0]["error"]["code"], json!(-32600));
    assert_eq!(lines[1]["id"], json!(2));
    assert_eq!(lines[1]["result"], json!({}));
}

#[test]
fn test_persistent_rollback_dir_cross_instance_auth_replay_tamper_and_dry_run() {
    let tmp = TempDir::new().unwrap();
    let rb_dir = tmp.path().join("rollback_store");
    let profile_dir = tmp.path().join("Default");
    std::fs::create_dir_all(&profile_dir).unwrap();
    std::fs::write(profile_dir.join("Last Version"), "156.0.8078.79\n").unwrap();
    let custody_out = tmp.path().join("custody_dir").join("manifest.json");

    let reg_a = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&rb_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // Dry-run preview must never persist a file to rollback_dir.
    let dry_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "chrome2rust_custody",
                "arguments": {
                    "path": profile_dir.to_string_lossy(),
                    "output_manifest": custody_out.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
        &reg_a,
    )
    .unwrap();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert_eq!(std::fs::read_dir(&rb_dir).unwrap().count(), 0);

    // Live action persists <snapshot_id>.rollback.json atomically.
    let live_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 702,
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
        &reg_a,
    )
    .unwrap();
    assert_eq!(live_resp["result"]["isError"], false);
    assert!(custody_out.is_file());
    let snap = parse_tool_text(&live_resp)["rollback_snapshot"].clone();
    let snap_id = snap["snapshot_id"].as_str().unwrap();
    let snap_file = rb_dir.join(format!("{snap_id}.rollback.json"));
    assert!(snap_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&snap_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Fresh registry B (empty memory, same rollback_dir) verifies from disk.
    let reg_b = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());

    // Tampered snapshot is rejected with -32003 and leaves the stored file intact.
    let mut tampered = snap.clone();
    tampered["restore_hint"] = json!("tampered");
    let tampered_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 703,
            "method": "guap/rollback",
            "params": { "snapshot": tampered, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(tampered_resp["error"]["code"], -32003);
    assert!(snap_file.is_file());
    assert!(custody_out.is_file());

    // Authentic snapshot succeeds once on fresh registry B and deletes the file.
    let ok_rb = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "guap/rollback",
            "params": { "snapshot": &snap, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(ok_rb["result"]["structuredContent"]["rolled_back"], true);
    assert!(!custody_out.exists());
    assert!(!snap_file.exists());

    // Replay fails with -32003 on both B and A.
    for (req_id, reg) in [(705, &reg_b), (706, &reg_a)] {
        let replay = handle_jsonrpc_request_with_registry(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "guap/rollback",
                "params": { "snapshot": &snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
            reg,
        )
        .unwrap();
        assert_eq!(replay["error"]["code"], -32003);
    }

    // Reject invalid snapshot IDs and oversized files.
    for bad_id in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        ".hidden",
        "a..b",
        "bad!id",
    ] {
        assert!(!validate_snapshot_id(bad_id), "expected invalid id: {bad_id:?}");
    }
    let long_id = "a".repeat(MAX_SNAPSHOT_ID_LEN + 1);
    assert!(!validate_snapshot_id(&long_id));

    let oversized_snap = RollbackSnapshot::new("chrome2rust_custody", "t.json", json!({}), "rm", true)
        .with_snapshot_id("rb-oversized-1");
    let oversized_path = rb_dir.join("rb-oversized-1.rollback.json");
    let oversized_file = std::fs::File::create(&oversized_path).unwrap();
    oversized_file.set_len((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64).unwrap();
    drop(oversized_file);
    let oversized_res = reg_b.lock().unwrap().verify_and_consume(&oversized_snap);
    assert_eq!(oversized_res.unwrap_err().code, -32003);
    assert!(oversized_path.is_file());

    // Reject symlinked rollback directory and symlinked snapshot file on Unix.
    #[cfg(unix)]
    {
        let real_dir = tmp.path().join("real_rb");
        std::fs::create_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym_rb");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(IssuedSnapshotRegistry::with_dir(&sym_dir).is_err());

        let sym_snap = RollbackSnapshot::new("chrome2rust_custody", "t.json", json!({}), "rm", true)
            .with_snapshot_id("rb-symlink-1");
        let target_file = tmp.path().join("target_snap.json");
        std::fs::write(&target_file, serde_json::to_vec(&sym_snap).unwrap()).unwrap();
        let sym_file = rb_dir.join("rb-symlink-1.rollback.json");
        std::os::unix::fs::symlink(&target_file, &sym_file).unwrap();
        let sym_res = reg_b.lock().unwrap().verify_and_consume(&sym_snap);
        assert_eq!(sym_res.unwrap_err().code, -32003);
        assert!(target_file.is_file());
    }
}
