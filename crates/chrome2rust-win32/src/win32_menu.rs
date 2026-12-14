use super::*;

pub(super) fn build_main_menu() -> w::SysResult<w::HMENU> {
    let menu = w::HMENU::CreateMenu()?;
    let file_m = w::HMENU::CreatePopupMenu()?;
    file_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_OPEN_FOLDER,
            text: "Open User Data / Profile / Cache...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_LOAD_DEFAULT_BROWSER,
            text: "Load Selected Local Browser",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXTRACT_CACHE,
            text: "Extract Filtered Cache Payloads...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_CSV,
            text: "Export Cache Table (CSV)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_TSV,
            text: "Export Cache Table (TSV)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_TABULAR,
            text: "Export Cache Table (Tabular Text)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_TEXT,
            text: "Export Cache Table (Plain Text Cards)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_HTML_H,
            text: "Export Cache Table (HTML Horizontal)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_HTML_V,
            text: "Export Cache Table (HTML Vertical)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_XML,
            text: "Export Cache Table (XML)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_JSON,
            text: "Export Cache Table (JSON)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_URLS,
            text: "Export Cache URLs (.txt)...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_HTML,
            text: "Generate HTML Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_JSON,
            text: "Generate JSON Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_MD,
            text: "Generate Markdown Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_ALL,
            text: "Generate Full Report Bundle...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXIT,
            text: "Exit",
        },
    ])?;

    let action_m = w::HMENU::CreatePopupMenu()?;
    action_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_COPY_URLS,
            text: "Copy Cache URLs",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_COPY_TSV,
            text: "Copy Cache Rows (TSV)",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_COPY_PREVIEW,
            text: "Copy Inspector Output",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_ENTRY_PROPS,
            text: "Selected Cache Entry Properties...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_ADMIN_MODE,
            text: "Toggle Admin / Maintenance Mode...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_DELETE_CACHE,
            text: "Delete Selected Standalone Cache File...",
        },
    ])?;

    let view_m = w::HMENU::CreatePopupMenu()?;
    view_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_ZERO,
            text: "Toggle Hide Zero-Length Files",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_MILLIS,
            text: "Toggle Milliseconds in Timestamps",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_DETECTED_EXT,
            text: "Extraction: Toggle Prefer Detected Extension",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_WEBSITE_DIRS,
            text: "Extraction: Toggle Website Directory Hierarchy",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TOGGLE_PEANUTS,
            text: "Decryption: Toggle Linux 'peanuts' Fallback",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_PREVIEW_AUTO,
            text: "Inspector Mode: Auto",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_PREVIEW_HEADERS,
            text: "Inspector Mode: HTTP Headers && Certs",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_PREVIEW_HEX,
            text: "Inspector Mode: Hex Dump",
        },
    ])?;

    let tools_m = w::HMENU::CreatePopupMenu()?;
    tools_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_CUSTODY_AUDIT,
            text: "Compute && Save SHA-256 Merkle Custody Audit...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE,
            text: "Cache Inspector",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 1,
            text: "Overview && Reports",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 2,
            text: "Forensic Findings",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 3,
            text: "Unified Timeline",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 4,
            text: "History && Downloads",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 5,
            text: "Credentials && Cookies",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 6,
            text: "Extensions && Bookmarks",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 7,
            text: "Sessions && Storage",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_TAB_BASE + 8,
            text: "Multi-Browser && Carvers",
        },
    ])?;

    let help_m = w::HMENU::CreatePopupMenu()?;
    help_m.append_item(&[w::MenuItem::Entry {
        cmd_id: IDM_ABOUT,
        text: "About Chrome2Rust Win32...",
    }])?;

    menu.append_item(&[
        w::MenuItem::Submenu {
            submenu: &file_m,
            text: "&File",
        },
        w::MenuItem::Submenu {
            submenu: &action_m,
            text: "&Action",
        },
        w::MenuItem::Submenu {
            submenu: &view_m,
            text: "&View",
        },
        w::MenuItem::Submenu {
            submenu: &tools_m,
            text: "&Tools",
        },
        w::MenuItem::Submenu {
            submenu: &help_m,
            text: "&Help",
        },
    ])?;
    Ok(menu)
}
