use super::*;

impl Win32App {
    fn trigger_export_browser_tool(&self) {
        if let Ok(Some(dest)) = pick_save_file(
            self.wnd.hwnd(),
            "Export Multi-Browser Tool Table",
            "chrome2rust_tool_export.csv",
            "csv",
            &[("CSV (*.csv)", "*.csv")],
        ) {
            let msg = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.ensure_browser_grid_loaded();
                match st.browser_grid.export_to_path(&dest, guap_export::ExportFormat::Csv) {
                    Ok(m) => format!(
                        "Exported {} rows to {} (SHA-256 Merkle root: {})",
                        st.browser_grid.row_count(),
                        dest.display(),
                        m.merkle_root_sha256
                    ),
                    Err(e) => format!("Export error: {e}"),
                }
            };
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&msg, "Multi-Browser Tool Export", co::MB::ICONINFORMATION);
        }
    }

    fn trigger_browse_and_load(&self) {
        let initial = self.state.lock().unwrap_or_else(|e| e.into_inner()).path_input.clone();
        if let Ok(Some(folder)) = pick_folder(
            self.wnd.hwnd(),
            "Select Chrome User Data, Profile, or Cache Folder",
            Some(&initial),
        ) {
            self.start_load_path(folder);
        }
    }

    fn start_load_path(&self, path: PathBuf) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.decrypt_enabled = self.chk_decrypt.is_checked();
            st.keys_text = self.keys_edit.text().unwrap_or_default();
            st.start_load(path);
            self.suppress_sync.store(true, Ordering::SeqCst);
            let _ = self.target_edit.set_text(&st.path_input);
            self.suppress_sync.store(false, Ordering::SeqCst);
            self.refresh_status_bar(&st);
        }
    }

    fn load_selected_browser(&self) {
        let idx = self.browser_combo.items().selected_index().unwrap_or(0) as usize;
        let target = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.discovered_browsers.get(idx).and_then(|b| {
                if b.user_data_dir.is_dir() {
                    Some(b.user_data_dir.clone())
                } else {
                    b.cache_root_dir.clone()
                }
            })
        };
        if let Some(dir) = target {
            self.start_load_path(dir);
        }
    }

    fn selected_cache_row_indices(&self) -> Vec<usize> {
        self.cache_pg
            .list
            .items()
            .iter_selected()
            .map(|it| it.index() as usize)
            .collect()
    }

    fn trigger_extract_cache(&self) {
        let sel = self.selected_cache_row_indices();
        let initial = self.state.lock().unwrap_or_else(|e| e.into_inner()).path_input.clone();
        if let Ok(Some(out_dir)) = pick_folder(
            self.wnd.hwnd(),
            "Select Destination Directory for Extracted Cache Payloads",
            Some(&initial),
        ) {
            let msg = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<_> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .cloned()
                    .collect();
                let refs: Vec<_> = entries.iter().collect();
                let res = st.extract_entries(&refs, &out_dir);
                self.refresh_status_bar(&st);
                res
            };
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&msg, "Cache Extraction", co::MB::ICONINFORMATION);
        }
    }

    fn trigger_export_cache(&self, fmt: ExportFormat, default_name: &str, ext: &str, filter: (&str, &str)) {
        let sel = self.selected_cache_row_indices();
        if let Ok(Some(dest)) = pick_save_file(
            self.wnd.hwnd(),
            "Export Chrome Cache Table",
            default_name,
            ext,
            &[filter],
        ) {
            let msg = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<_> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .cloned()
                    .collect();
                let res = st.export_table(&entries, &dest, fmt);
                self.refresh_status_bar(&st);
                res
            };
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&msg, "Cache Table Export", co::MB::ICONINFORMATION);
        }
    }

    fn trigger_export_any(&self) {
        let sel = self.selected_cache_row_indices();
        let filters = [
            ("CSV (*.csv)", "*.csv"),
            ("TSV (*.tsv)", "*.tsv"),
            ("JSON (*.json)", "*.json"),
            ("HTML Table (*.html)", "*.html"),
            ("XML (*.xml)", "*.xml"),
            ("Tabular Text (*.txt)", "*.txt"),
        ];
        if let Ok(Some(dest)) = pick_save_file(
            self.wnd.hwnd(),
            "Export Chrome Cache Table",
            "chrome_cache_export.csv",
            "csv",
            &filters,
        ) {
            let ext = dest
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let fmt = match ext.as_str() {
                "tsv" => ExportFormat::Tab,
                "json" => ExportFormat::Json,
                "html" | "htm" => ExportFormat::HtmlHorizontal,
                "xml" => ExportFormat::Xml,
                "txt" => ExportFormat::Tabular,
                _ => ExportFormat::Csv,
            };
            let msg = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<_> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .cloned()
                    .collect();
                let res = st.export_table(&entries, &dest, fmt);
                self.refresh_status_bar(&st);
                res
            };
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&msg, "Cache Table Export", co::MB::ICONINFORMATION);
        }
    }

    fn trigger_export_urls(&self) {
        let sel = self.selected_cache_row_indices();
        if let Ok(Some(dest)) = pick_save_file(
            self.wnd.hwnd(),
            "Export Chrome Cache URLs",
            "chrome_cache_urls.txt",
            "txt",
            &[("URLs Text File (*.txt)", "*.txt")],
        ) {
            let msg = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let urls: Vec<String> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .map(|e| e.url.clone())
                    .collect();
                match std::fs::write(&dest, urls.join("\n")) {
                    Ok(()) => {
                        let m = format!("Exported {} URL(s) to {}", urls.len(), dest.display());
                        st.status_message = m.clone();
                        self.refresh_status_bar(&st);
                        m
                    }
                    Err(e) => {
                        let m = format!("Write error: {e}");
                        st.status_message = m.clone();
                        self.refresh_status_bar(&st);
                        m
                    }
                }
            };
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&msg, "Export Cache URLs", co::MB::ICONINFORMATION);
        }
    }

    fn trigger_report(&self, fmt: ReportFormat) {
        if self.state.lock().unwrap_or_else(|e| e.into_inner()).report.is_none() {
            let _ = self.wnd.hwnd().MessageBox(
                "Load a Chrome User Data or Profile directory before generating reports.",
                "No Profile Loaded",
                co::MB::ICONINFORMATION,
            );
            return;
        }
        let target = if fmt == ReportFormat::All {
            pick_folder(
                self.wnd.hwnd(),
                "Select Directory for Full Report Bundle (HTML + JSON + Markdown)",
                None,
            )
            .ok()
            .flatten()
        } else {
            let (def, ext, filter) = match fmt {
                ReportFormat::Html => ("chrome2rust_forensic_report.html", "html", ("HTML Report", "*.html")),
                ReportFormat::Json => ("chrome2rust_forensic_report.json", "json", ("JSON Report", "*.json")),
                ReportFormat::Markdown => ("chrome2rust_forensic_report.md", "md", ("Markdown Report", "*.md")),
                ReportFormat::All => unreachable!(),
            };
            pick_save_file(self.wnd.hwnd(), "Save Forensic Report", def, ext, &[filter])
                .ok()
                .flatten()
        };

        if let Some(dest) = target {
            let res = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let r = st.write_forensic_report(&dest, fmt);
                self.refresh_status_bar(&st);
                r
            };
            match res {
                Ok(msg) => {
                    let _ = self
                        .wnd
                        .hwnd()
                        .MessageBox(&msg, "Forensic Report", co::MB::ICONINFORMATION);
                }
                Err(e) => {
                    let _ = self.wnd.hwnd().MessageBox(&e, "Report Error", co::MB::ICONERROR);
                }
            }
        }
    }

    fn trigger_custody_audit(&self) {
        let save_dest = pick_save_file(
            self.wnd.hwnd(),
            "Save Chain-of-Custody Manifest (Cancel to compute preview only)",
            "custody_manifest.json",
            "json",
            &[("JSON Manifest", "*.json"), ("CSV Manifest", "*.csv")],
        )
        .ok()
        .flatten();

        let res = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = st.generate_custody(save_dest.as_deref());
            self.refresh_status_bar(&st);
            r
        };
        match res {
            Ok(m) => {
                let summary = format!(
                    "Chain-of-Custody Verification Complete\n\nArtifacts Hashed: {}\nTotal Bytes: {}\nMerkle Root (SHA-256):\n{}\n{}",
                    m.artifact_count,
                    format_bytes(m.total_bytes),
                    m.merkle_root_sha256,
                    save_dest
                        .as_ref()
                        .map(|p| format!("\nSaved to: {}", p.display()))
                        .unwrap_or_default()
                );
                let _ = self
                    .wnd
                    .hwnd()
                    .MessageBox(&summary, "SHA-256 Merkle Custody Audit", co::MB::ICONINFORMATION);
            }
            Err(e) => {
                let _ = self.wnd.hwnd().MessageBox(&e, "Custody Audit Error", co::MB::ICONERROR);
            }
        }
    }

    fn toggle_operating_mode(&self) {
        let current = self.state.lock().unwrap_or_else(|e| e.into_inner()).operating_mode;
        let next = if current.is_admin() {
            chrome2rust_core::mode::OperatingMode::Forensics
        } else {
            let confirm = self.wnd.hwnd().MessageBox(
                "Switch from strictly read-only Forensics mode to Admin / Maintenance mode?\n\n\
                 WARNING: Admin / Maintenance mode enables deleting standalone cache files on disk. \
                 Do not enable Admin mode while examining evidentiary targets.",
                "Enable Admin / Maintenance Mode",
                co::MB::YESNO | co::MB::ICONWARNING,
            );
            if confirm != Ok(co::DLGID::YES) {
                return;
            }
            chrome2rust_core::mode::OperatingMode::Admin
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.operating_mode = next;
            st.status_message = if next.is_admin() {
                "WARNING: Admin / Maintenance mode enabled (standalone cache deletion unlocked).".to_string()
            } else {
                "Returned to strictly read-only Forensics mode.".to_string()
            };
            self.refresh_status_bar(&st);
        }
        self.apply_operating_mode_ui(next);
    }

    fn trigger_delete_selected(&self) {
        let mode = self.state.lock().unwrap_or_else(|e| e.into_inner()).operating_mode;
        if let Err(err) = chrome2rust_core::mode::authorize_admin_delete(mode) {
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&err.to_string(), "Read-Only Forensics Mode", co::MB::ICONWARNING);
            return;
        }
        let sel = self.selected_cache_row_indices();
        if sel.is_empty() {
            let _ = self.wnd.hwnd().MessageBox(
                "Select one or more standalone cache entries first.",
                "No Selection",
                co::MB::ICONINFORMATION,
            );
            return;
        }
        let confirm = self.wnd.hwnd().MessageBox(
            &format!(
                "Delete {} selected standalone cache file(s) (*_0 or Blockfile f_xxxxxx)?\n(Entries inside shared Blockfile data_N containers are preserved.)",
                sel.len()
            ),
            "Confirm Standalone Cache File Deletion",
            co::MB::YESNO | co::MB::ICONWARNING,
        );
        if confirm != Ok(co::DLGID::YES) {
            return;
        }
        let (msg, deleted_ok, reload_path) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entries: Vec<_> = st
                .selected_or_filtered_entries(&sel, true)
                .into_iter()
                .cloned()
                .collect();
            let refs: Vec<_> = entries.iter().collect();
            match st.delete_entries(&refs) {
                Ok(msg) => {
                    let p = if st.path_input.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(st.path_input.trim()))
                    };
                    (msg, true, p)
                }
                Err(err) => (err, false, None),
            }
        };
        let _ = self.wnd.hwnd().MessageBox(
            &msg,
            "Delete Cache Files",
            if deleted_ok {
                co::MB::ICONINFORMATION
            } else {
                co::MB::ICONWARNING
            },
        );
        if let Some(p) = reload_path {
            self.start_load_path(p);
        }
    }

    pub(super) fn register_events(&self) {
        let self2 = self.clone();
        self.wnd.on().wm_create(move |_| {
            {
                let st = self2.state.lock().unwrap_or_else(|e| e.into_inner());
                self2.suppress_sync.store(true, Ordering::SeqCst);
                let _ = self2.target_edit.set_text(&st.path_input);
                self2.chk_decrypt.set_check(st.decrypt_enabled);
                let _ = self2.keys_edit.set_text(&st.keys_text);
                self2.suppress_sync.store(false, Ordering::SeqCst);

                let browser_labels: Vec<String> = if st.discovered_browsers.is_empty() {
                    vec!["(No local Chromium browser detected)".to_string()]
                } else {
                    st.discovered_browsers
                        .iter()
                        .map(|b| format!("{} ({} profiles)", b.name, b.profiles.len()))
                        .collect()
                };
                let _ = self2.browser_combo.items().add(&browser_labels);
                self2.browser_combo.items().select(Some(0));
            }

            let _ = self2.wnd.hwnd().SetTimer(TIMER_POLL_ID, 100, None);
            let init_mode = self2.state.lock().unwrap_or_else(|e| e.into_inner()).operating_mode;
            self2.apply_operating_mode_ui(init_mode);
            self2.refresh_all_views();
            self2.layout_active_tab_page(0);

            let (init_path, init_pick) = {
                let mut st = self2.state.lock().unwrap_or_else(|e| e.into_inner());
                (st.initial_load_path.take(), st.initial_pick)
            };
            if let Some(p) = init_path {
                self2.start_load_path(p);
            } else if init_pick {
                self2.trigger_browse_and_load();
            }
            Ok(0)
        });

        let self2 = self.clone();
        self.wnd.on().wm_timer(TIMER_POLL_ID, move || {
            let outcome = {
                let mut st = self2.state.lock().unwrap_or_else(|e| e.into_inner());
                let out = st.poll_worker();
                if out.status_changed {
                    self2.refresh_status_bar(&st);
                }
                out
            };
            if outcome.finished {
                self2.refresh_all_views();
            }
            Ok(())
        });

        let self2 = self.clone();
        self.wnd.on().wm_destroy(move || {
            let _ = self2.wnd.hwnd().KillTimer(TIMER_POLL_ID);
            Ok(())
        });

        let self2 = self.clone();
        self.wnd.on().wm_size(move |_| {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            Ok(())
        });

        let self2 = self.clone();
        self.tab.on().tcn_sel_change(move || {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            if idx == 8 {
                self2.refresh_browser_tools_tab();
            }
            Ok(())
        });

        // Top toolbar controls
        {
            let app = self.clone();
            self.target_edit.on().en_change(move || {
                app.sync_controls_to_state();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.chk_decrypt.on().bn_clicked(move || {
                app.sync_controls_to_state();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.keys_edit.on().en_change(move || {
                app.sync_controls_to_state();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_browse.on().bn_clicked(move || {
                app.trigger_browse_and_load();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_load.on().bn_clicked(move || {
                app.sync_controls_to_state();
                let started = {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    let ok = st.start_load_from_input();
                    app.refresh_status_bar(&st);
                    ok
                };
                if !started {
                    app.trigger_browse_and_load();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_open_browser.on().bn_clicked(move || {
                app.load_selected_browser();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.profile_combo.on().cbn_sel_change(move || {
                let sel = app.profile_combo.items().selected_index().unwrap_or(0);
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.selected_profile_idx = if sel == 0 { None } else { Some((sel - 1) as usize) };
                    st.selected_filtered_pos = None;
                    st.rebuild_cache_view();
                }
                app.refresh_cache_list_and_preview();
                app.refresh_findings_tab();
                app.refresh_timeline_tab();
                app.refresh_history_tab();
                app.refresh_creds_tab();
                app.refresh_extensions_tab();
                app.refresh_sessions_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_extract.on().bn_clicked(move || {
                app.trigger_extract_cache();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_export.on().bn_clicked(move || {
                app.trigger_export_any();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_custody.on().bn_clicked(move || {
                app.trigger_custody_audit();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_mode.on().bn_clicked(move || {
                app.toggle_operating_mode();
                Ok(())
            });
        }

        // Cache Inspector controls
        {
            let app = self.clone();
            self.cache_pg.filter_edit.on().en_change(move || {
                app.sync_controls_to_state();
                app.state.lock().unwrap_or_else(|e| e.into_inner()).apply_cache_filter();
                app.refresh_cache_list_and_preview();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.cat_combo.on().cbn_sel_change(move || {
                app.sync_controls_to_state();
                app.state.lock().unwrap_or_else(|e| e.into_inner()).apply_cache_filter();
                app.refresh_cache_list_and_preview();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.chk_no_zero.on().bn_clicked(move || {
                app.sync_controls_to_state();
                app.state.lock().unwrap_or_else(|e| e.into_inner()).apply_cache_filter();
                app.refresh_cache_list_and_preview();
                Ok(())
            });
        }
        for (button, mode) in [
            (&self.cache_pg.btn_prev_auto, PreviewMode::Auto),
            (&self.cache_pg.btn_prev_hdr, PreviewMode::Headers),
            (&self.cache_pg.btn_prev_hex, PreviewMode::Hex),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                app.state.lock().unwrap_or_else(|e| e.into_inner()).preview_mode = mode;
                app.refresh_cache_list_and_preview();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.btn_copy_url.on().bn_clicked(move || {
                let sel = app.selected_cache_row_indices();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                let urls: Vec<String> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .map(|e| e.url.clone())
                    .collect();
                if !urls.is_empty() && copy_to_clipboard(&urls.join("\n")) {
                    st.status_message = format!("Copied {} URL(s) to clipboard.", urls.len());
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.btn_copy_tsv.on().bn_clicked(move || {
                let sel = app.selected_cache_row_indices();
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<_> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .cloned()
                    .collect();
                if let Ok(tsv) = chrome2rust_cache::export::render_cache_export(
                    &entries,
                    ExportFormat::Tab,
                    &st.active_cache_columns,
                    true,
                    st.show_millis,
                ) && copy_to_clipboard(&tsv)
                {
                    st.status_message = format!("Copied {} cache row(s) as TSV.", entries.len());
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.btn_props.on().bn_clicked(move || {
                let msg = {
                    let st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.selected_cache_entry().map(|e| st.format_entry_properties(e))
                };
                if let Some(txt) = msg {
                    let _ = app
                        .wnd
                        .hwnd()
                        .MessageBox(&txt, "Cache Entry Properties", co::MB::ICONINFORMATION);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.btn_delete.on().bn_clicked(move || {
                app.trigger_delete_selected();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.list.on().lvn_item_changed(move |p| {
                if p.uNewState.has(co::LVIS::SELECTED) && p.iItem >= 0 {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.selected_filtered_pos = Some(p.iItem as usize);
                    if let Some(entry) = st.selected_cache_entry() {
                        let txt = st.format_entry_preview(entry);
                        let _ = app.cache_pg.inspector.set_text(&txt);
                    }
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.list.on().nm_dbl_clk(move |_| {
                let msg = {
                    let st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.selected_cache_entry().map(|e| st.format_entry_properties(e))
                };
                if let Some(txt) = msg {
                    let _ = app
                        .wnd
                        .hwnd()
                        .MessageBox(&txt, "Cache Entry Properties", co::MB::ICONINFORMATION);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.cache_pg.list.on().lvn_column_click(move |p| {
                let field = match p.iSubItem {
                    0 => Some(CacheSortField::Url),
                    1 => Some(CacheSortField::ContentType),
                    2 => Some(CacheSortField::DetectedContentType),
                    3 => Some(CacheSortField::DetectedExtension),
                    4 => Some(CacheSortField::FileSize),
                    5 => Some(CacheSortField::MimeMismatch),
                    6 => Some(CacheSortField::ServerResponse),
                    7 => Some(CacheSortField::LastAccessed),
                    8 => Some(CacheSortField::CacheName),
                    _ => None,
                };
                if let Some(sf) = field {
                    let shift_held = w::GetAsyncKeyState(co::VK::SHIFT);
                    app.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .toggle_sort(sf, shift_held);
                    app.refresh_cache_list_and_preview();
                }
                Ok(())
            });
        }

        // Overview report buttons
        for (button, fmt) in [
            (&self.overview_pg.btn_html, ReportFormat::Html),
            (&self.overview_pg.btn_json, ReportFormat::Json),
            (&self.overview_pg.btn_md, ReportFormat::Markdown),
            (&self.overview_pg.btn_bundle, ReportFormat::All),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                app.trigger_report(fmt);
                Ok(())
            });
        }

        // Findings, Timeline, History, Creds, Extensions, Sessions filter controls
        {
            let app = self.clone();
            self.findings_pg.sev_combo.on().cbn_sel_change(move || {
                app.refresh_findings_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.findings_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_findings_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.timeline_pg.mode_combo.on().cbn_sel_change(move || {
                app.refresh_timeline_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.timeline_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_timeline_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.history_pg.mode_combo.on().cbn_sel_change(move || {
                app.refresh_history_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.history_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_history_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.creds_pg.mode_combo.on().cbn_sel_change(move || {
                app.refresh_creds_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.creds_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_creds_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.ext_pg.mode_combo.on().cbn_sel_change(move || {
                app.refresh_extensions_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.ext_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_extensions_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.sess_pg.mode_combo.on().cbn_sel_change(move || {
                app.refresh_sessions_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.sess_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_sessions_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.browser_pg.tool_combo.on().cbn_sel_change(move || {
                app.refresh_browser_tools_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.browser_pg.btn_apply.on().bn_clicked(move || {
                app.refresh_browser_tools_tab();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.browser_pg.btn_export.on().bn_clicked(move || {
                app.trigger_export_browser_tool();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.browser_pg.list.on().lvn_item_changed(move |p| {
                if p.uNewState.has(co::LVIS::SELECTED) && p.iItem >= 0 {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.browser_grid.selected_row = Some(p.iItem as usize);
                    let txt = st.browser_grid.format_inspector_crlf();
                    let _ = app.browser_pg.inspector.set_text(&txt);
                }
                Ok(())
            });
        }

        // Menu Bar Commands
        let wire_menu = |id: u16, handler: Box<dyn Fn(&Win32App)>| {
            let app = self.clone();
            self.wnd.on().wm_command_acc_menu(id, move || {
                handler(&app);
                Ok(())
            });
        };
        wire_menu(IDM_OPEN_FOLDER, Box::new(|a| a.trigger_browse_and_load()));
        wire_menu(IDM_LOAD_DEFAULT_BROWSER, Box::new(|a| a.load_selected_browser()));
        wire_menu(IDM_EXTRACT_CACHE, Box::new(|a| a.trigger_extract_cache()));
        wire_menu(
            IDM_EXPORT_CSV,
            Box::new(|a| a.trigger_export_cache(ExportFormat::Csv, "chrome_cache_export.csv", "csv", ("CSV", "*.csv"))),
        );
        wire_menu(
            IDM_EXPORT_TSV,
            Box::new(|a| a.trigger_export_cache(ExportFormat::Tab, "chrome_cache_export.tsv", "tsv", ("TSV", "*.tsv"))),
        );
        wire_menu(
            IDM_EXPORT_TABULAR,
            Box::new(|a| {
                a.trigger_export_cache(
                    ExportFormat::Tabular,
                    "chrome_cache_tabular.txt",
                    "txt",
                    ("Tabular Text", "*.txt"),
                )
            }),
        );
        wire_menu(
            IDM_EXPORT_TEXT,
            Box::new(|a| {
                a.trigger_export_cache(
                    ExportFormat::Text,
                    "chrome_cache_records.txt",
                    "txt",
                    ("Plain Text", "*.txt"),
                )
            }),
        );
        wire_menu(
            IDM_EXPORT_HTML_H,
            Box::new(|a| {
                a.trigger_export_cache(
                    ExportFormat::HtmlHorizontal,
                    "chrome_cache_table.html",
                    "html",
                    ("HTML Table", "*.html"),
                )
            }),
        );
        wire_menu(
            IDM_EXPORT_HTML_V,
            Box::new(|a| {
                a.trigger_export_cache(
                    ExportFormat::HtmlVertical,
                    "chrome_cache_cards.html",
                    "html",
                    ("HTML Cards", "*.html"),
                )
            }),
        );
        wire_menu(
            IDM_EXPORT_XML,
            Box::new(|a| a.trigger_export_cache(ExportFormat::Xml, "chrome_cache_export.xml", "xml", ("XML", "*.xml"))),
        );
        wire_menu(
            IDM_EXPORT_JSON,
            Box::new(|a| {
                a.trigger_export_cache(
                    ExportFormat::Json,
                    "chrome_cache_export.json",
                    "json",
                    ("JSON", "*.json"),
                )
            }),
        );
        wire_menu(IDM_EXPORT_URLS, Box::new(|a| a.trigger_export_urls()));
        wire_menu(IDM_REPORT_HTML, Box::new(|a| a.trigger_report(ReportFormat::Html)));
        wire_menu(IDM_REPORT_JSON, Box::new(|a| a.trigger_report(ReportFormat::Json)));
        wire_menu(IDM_REPORT_MD, Box::new(|a| a.trigger_report(ReportFormat::Markdown)));
        wire_menu(IDM_REPORT_ALL, Box::new(|a| a.trigger_report(ReportFormat::All)));
        wire_menu(
            IDM_EXIT,
            Box::new(|a| {
                let _ = a.wnd.hwnd().DestroyWindow();
            }),
        );
        wire_menu(
            IDM_COPY_URLS,
            Box::new(|a| {
                let sel = a.selected_cache_row_indices();
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                let urls: Vec<String> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .map(|e| e.url.clone())
                    .collect();
                if !urls.is_empty() && copy_to_clipboard(&urls.join("\n")) {
                    st.status_message = format!("Copied {} URL(s) to clipboard.", urls.len());
                    a.refresh_status_bar(&st);
                }
            }),
        );
        wire_menu(
            IDM_COPY_TSV,
            Box::new(|a| {
                let sel = a.selected_cache_row_indices();
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                let entries: Vec<_> = st
                    .selected_or_filtered_entries(&sel, !sel.is_empty())
                    .into_iter()
                    .cloned()
                    .collect();
                if let Ok(tsv) = chrome2rust_cache::export::render_cache_export(
                    &entries,
                    ExportFormat::Tab,
                    &st.active_cache_columns,
                    true,
                    st.show_millis,
                ) && copy_to_clipboard(&tsv)
                {
                    st.status_message = format!("Copied {} cache row(s) as TSV.", entries.len());
                    a.refresh_status_bar(&st);
                }
            }),
        );
        wire_menu(
            IDM_COPY_PREVIEW,
            Box::new(|a| {
                if let Ok(txt) = a.cache_pg.inspector.text()
                    && copy_to_clipboard(&txt)
                {
                    let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied inspector text to clipboard.".to_string();
                    a.refresh_status_bar(&st);
                }
            }),
        );
        wire_menu(
            IDM_ENTRY_PROPS,
            Box::new(|a| {
                let msg = {
                    let st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.selected_cache_entry().map(|e| st.format_entry_properties(e))
                };
                if let Some(txt) = msg {
                    let _ = a
                        .wnd
                        .hwnd()
                        .MessageBox(&txt, "Cache Entry Properties", co::MB::ICONINFORMATION);
                }
            }),
        );
        wire_menu(IDM_TOGGLE_ADMIN_MODE, Box::new(|a| a.toggle_operating_mode()));
        wire_menu(IDM_DELETE_CACHE, Box::new(|a| a.trigger_delete_selected()));
        wire_menu(
            IDM_TOGGLE_ZERO,
            Box::new(|a| {
                {
                    let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.hide_zero_length = !st.hide_zero_length;
                    a.cache_pg.chk_no_zero.set_check(st.hide_zero_length);
                    st.apply_cache_filter();
                }
                a.refresh_cache_list_and_preview();
            }),
        );
        wire_menu(
            IDM_TOGGLE_MILLIS,
            Box::new(|a| {
                a.state.lock().unwrap_or_else(|e| e.into_inner()).show_millis ^= true;
                a.refresh_cache_list_and_preview();
                a.refresh_timeline_tab();
            }),
        );
        wire_menu(
            IDM_TOGGLE_DETECTED_EXT,
            Box::new(|a| {
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                st.extract_prefer_detected_ext = !st.extract_prefer_detected_ext;
                let state_str = if st.extract_prefer_detected_ext { "ON" } else { "OFF" };
                st.status_message = format!("Extraction prefer detected extension: {state_str}");
                a.refresh_status_bar(&st);
            }),
        );
        wire_menu(
            IDM_TOGGLE_WEBSITE_DIRS,
            Box::new(|a| {
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                st.extract_website_dirs = !st.extract_website_dirs;
                let state_str = if st.extract_website_dirs { "ON" } else { "OFF" };
                st.status_message = format!("Extraction website directory structure: {state_str}");
                a.refresh_status_bar(&st);
            }),
        );
        wire_menu(
            IDM_TOGGLE_PEANUTS,
            Box::new(|a| {
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                st.allow_peanuts = !st.allow_peanuts;
                let state_str = if st.allow_peanuts { "ON" } else { "OFF" };
                st.status_message =
                    format!("Linux Chromium 'peanuts' key fallback: {state_str} (reload target to apply)");
                a.refresh_status_bar(&st);
            }),
        );
        wire_menu(
            IDM_PREVIEW_AUTO,
            Box::new(|a| {
                a.state.lock().unwrap_or_else(|e| e.into_inner()).preview_mode = PreviewMode::Auto;
                a.refresh_cache_list_and_preview();
            }),
        );
        wire_menu(
            IDM_PREVIEW_HEADERS,
            Box::new(|a| {
                a.state.lock().unwrap_or_else(|e| e.into_inner()).preview_mode = PreviewMode::Headers;
                a.refresh_cache_list_and_preview();
            }),
        );
        wire_menu(
            IDM_PREVIEW_HEX,
            Box::new(|a| {
                a.state.lock().unwrap_or_else(|e| e.into_inner()).preview_mode = PreviewMode::Hex;
                a.refresh_cache_list_and_preview();
            }),
        );
        wire_menu(IDM_CUSTODY_AUDIT, Box::new(|a| a.trigger_custody_audit()));
        for idx in 0u16..9u16 {
            wire_menu(
                IDM_TAB_BASE + idx,
                Box::new(move |a| {
                    a.select_tab_index(u32::from(idx));
                    if idx == 8 {
                        a.refresh_browser_tools_tab();
                    }
                }),
            );
        }
        wire_menu(
            IDM_ABOUT,
            Box::new(|a| {
                let _ = a.wnd.hwnd().MessageBox(
                    concat!(
                        "Chrome2Rust Forensic Workstation v",
                        env!("CARGO_PKG_VERSION"),
                        "\nNative Win32 Edition (WinSafe, zero GPU dependencies)\nPart of the GUAP Ecosystem (guap.ca)\nLicensed under Apache-2.0",
                    ),
                    "About Chrome2Rust",
                    co::MB::ICONINFORMATION,
                );
            }),
        );
    }
}
