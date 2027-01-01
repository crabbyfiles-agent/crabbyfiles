//! Explorer "Send to" dialog over core `send_to`: Desktop
//! shortcut, Documents, compressed folder, mail recipient
//! (`.eml` draft opened in the mail client), removable
//! drives, and user-managed custom folders (add the current
//! folder with `A`, remove a custom row with Delete; the list
//! persists in `send-to-destinations.txt` in the config dir).
//! Execution is the core planner/executor: collision-unique
//! outputs, never overwrite, per-item report in the status
//! bar. Refusals (missing destination, folder as mail
//! attachment, oversize mail) stay in the dialog as an error
//! banner so the user can pick another destination.

use crate::*;

const SEND_TO_VISIBLE: usize = 8;
const SEND_TO_ROW_H: f32 = 46.0;

pub(crate) struct SendToRow {
    pub label: String,
    pub sub: String,
    pub kind: crabby_core::SendToKind,
    pub dir: PathBuf,
    /// User-managed custom folder (removable with Delete).
    pub custom: bool,
    /// Destination folder currently exists.
    pub available: bool,
}

pub(crate) struct SendToDlg {
    pub sources: Vec<PathBuf>,
    pub current_dir: PathBuf,
    pub rows: Vec<SendToRow>,
    pub selected: usize,
    pub scroll: usize,
    pub error: Option<String>,
}

impl SendToDlg {
    fn clamp_selection(&mut self) {
        if self.rows.is_empty() {
            self.selected = 0;
            self.scroll = 0;
            return;
        }
        self.selected = self.selected.min(self.rows.len() - 1);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + SEND_TO_VISIBLE {
            self.scroll = self.selected + 1 - SEND_TO_VISIBLE;
        }
    }
}

/// Custom-destination store sidecar, next to the other config
/// files. `CRABBY_SEND_TO_FILE` overrides (tests/portable).
pub(crate) fn send_to_store_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_SEND_TO_FILE") {
        return PathBuf::from(path);
    }
    settings::config_dir().join("send-to-destinations.txt")
}

impl App {
    /// Build the destination rows for the current selection:
    /// Desktop shortcut, Documents, compressed folder and mail
    /// draft in the current folder, removable drives, then
    /// custom folders.
    fn send_to_rows(&self, current_dir: &Path) -> Vec<SendToRow> {
        use crabby_core::SendToKind;
        let mut rows = Vec::new();
        let places = places();
        let place = |label: &str| {
            places
                .iter()
                .find(|place| place.label == label)
                .map(|place| place.path.clone())
        };
        if let Some(desktop) = place("Desktop") {
            rows.push(SendToRow {
                label: i18n::t("sendto.desktop"),
                sub: i18n::tf(
                    "sendto.shortcut_sub",
                    &[("path", &desktop.display().to_string())],
                ),
                kind: SendToKind::Shortcut,
                dir: desktop,
                custom: false,
                available: true,
            });
        }
        if let Some(documents) = place("Documents") {
            rows.push(SendToRow {
                label: i18n::t("sendto.documents"),
                sub: i18n::tf(
                    "sendto.copy_sub",
                    &[("path", &documents.display().to_string())],
                ),
                kind: SendToKind::Copy,
                dir: documents,
                custom: false,
                available: true,
            });
        }
        rows.push(SendToRow {
            label: i18n::t("sendto.compressed"),
            sub: i18n::tf(
                "sendto.compressed_sub",
                &[("path", &current_dir.display().to_string())],
            ),
            kind: SendToKind::Compressed,
            dir: current_dir.to_path_buf(),
            custom: false,
            available: current_dir.is_dir(),
        });
        rows.push(SendToRow {
            label: i18n::t("sendto.mail"),
            sub: i18n::t("sendto.mail_sub"),
            kind: SendToKind::MailDraft,
            dir: current_dir.to_path_buf(),
            custom: false,
            available: current_dir.is_dir(),
        });
        for volume in crabby_core::enumerate_volumes() {
            if volume.kind != crabby_core::VolumeKind::Removable || !volume.mount_point.is_dir() {
                continue;
            }
            let name = volume
                .label
                .clone()
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| volume.mount_point.display().to_string());
            rows.push(SendToRow {
                label: i18n::tf("sendto.removable", &[("name", &name)]),
                sub: i18n::tf(
                    "sendto.copy_sub",
                    &[("path", &volume.mount_point.display().to_string())],
                ),
                kind: SendToKind::Copy,
                dir: volume.mount_point,
                custom: false,
                available: true,
            });
        }
        for entry in self.send_to_custom.entries() {
            let available = entry.is_dir();
            let name = entry
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.display().to_string());
            rows.push(SendToRow {
                label: i18n::tf("sendto.custom", &[("name", &name)]),
                sub: if available {
                    i18n::tf("sendto.copy_sub", &[("path", &entry.display().to_string())])
                } else {
                    i18n::tf("sendto.missing", &[("path", &entry.display().to_string())])
                },
                kind: SendToKind::Copy,
                dir: entry.clone(),
                custom: true,
                available,
            });
        }
        rows
    }

    /// Context-menu / command-palette *Send to…* for the
    /// current selection.
    pub(crate) fn open_send_to(&mut self) {
        let sources: Vec<PathBuf> = self
            .selected_entries()
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        if sources.is_empty() {
            self.tab().status = i18n::t("sendto.nothing_selected");
            return;
        }
        let current_dir = self.tab_ref().current.clone();
        let rows = self.send_to_rows(&current_dir);
        self.send_to_dlg = Some(SendToDlg {
            sources,
            current_dir,
            rows,
            selected: 0,
            scroll: 0,
            error: None,
        });
        self.focus = Focus::None;
    }

    fn save_send_to_custom(&self) {
        let _ = self.send_to_custom.save_to(&self.send_to_custom_path);
    }

    /// `A` in the dialog: add the current folder as a custom
    /// destination and select its row.
    fn send_to_add_current(&mut self) {
        let Some(current_dir) = self.send_to_dlg.as_ref().map(|dlg| dlg.current_dir.clone()) else {
            return;
        };
        match self.send_to_custom.add(&current_dir) {
            Ok(_) => {
                self.save_send_to_custom();
                let rows = self.send_to_rows(&current_dir);
                if let Some(dlg) = &mut self.send_to_dlg {
                    dlg.rows = rows;
                    dlg.error = None;
                    if let Some(index) = dlg
                        .rows
                        .iter()
                        .position(|row| row.custom && row.dir == current_dir)
                    {
                        dlg.selected = index;
                    }
                    dlg.clamp_selection();
                }
                self.tab().status = i18n::tf(
                    "sendto.added",
                    &[("path", &current_dir.display().to_string())],
                );
            }
            Err(refusal) => {
                if let Some(dlg) = &mut self.send_to_dlg {
                    dlg.error = Some(refusal.to_string());
                }
            }
        }
    }

    /// Delete in the dialog: remove the selected custom row.
    fn send_to_remove_selected(&mut self) {
        let Some((dir, current_dir)) = self.send_to_dlg.as_ref().and_then(|dlg| {
            dlg.rows
                .get(dlg.selected)
                .filter(|row| row.custom)
                .map(|row| (row.dir.clone(), dlg.current_dir.clone()))
        }) else {
            return;
        };
        if self.send_to_custom.remove(&dir) {
            self.save_send_to_custom();
            let rows = self.send_to_rows(&current_dir);
            if let Some(dlg) = &mut self.send_to_dlg {
                dlg.rows = rows;
                dlg.error = None;
                dlg.clamp_selection();
            }
            self.tab().status = i18n::tf("sendto.removed", &[("path", &dir.display().to_string())]);
        }
    }

    fn choose_send_to(&mut self, row: usize) {
        let Some((sources, destination)) = self.send_to_dlg.as_ref().and_then(|dlg| {
            dlg.rows.get(row).map(|row| {
                (
                    dlg.sources.clone(),
                    crabby_core::SendToDestination {
                        kind: row.kind,
                        dir: row.dir.clone(),
                        label: row.label.clone(),
                    },
                )
            })
        }) else {
            return;
        };
        let plan = match crabby_core::plan_send_to(&sources, &destination) {
            Ok(plan) => plan,
            Err(refusal) => {
                if let Some(dlg) = &mut self.send_to_dlg {
                    dlg.error = Some(i18n::tf(
                        "sendto.refused",
                        &[("error", &refusal.to_string())],
                    ));
                }
                return;
            }
        };
        let report = crabby_core::execute_send_to(&plan);
        let dest = destination.dir.display().to_string();
        let status =
            if destination.kind == crabby_core::SendToKind::MailDraft && report.is_complete() {
                // Open the draft in the mail client; if that fails
                // the saved .eml path is the honest fallback.
                match report.outputs().first() {
                    Some(draft) if platform::shell::open_path(draft).is_ok() => i18n::tf(
                        "sendto.mail_opened",
                        &[("path", &draft.display().to_string())],
                    ),
                    Some(draft) => i18n::tf(
                        "sendto.mail_saved",
                        &[("path", &draft.display().to_string())],
                    ),
                    None => i18n::tf(
                        "sendto.partial",
                        &[
                            ("ok", &report.succeeded().to_string()),
                            ("failed", &report.failed().to_string()),
                            ("dest", &dest),
                        ],
                    ),
                }
            } else if report.is_complete() {
                i18n::tf(
                    "sendto.done",
                    &[("count", &report.succeeded().to_string()), ("dest", &dest)],
                )
            } else {
                let first_failure = report
                    .items
                    .iter()
                    .find(|item| !item.ok)
                    .map(|item| item.detail.clone())
                    .unwrap_or_default();
                format!(
                    "{} ({first_failure})",
                    i18n::tf(
                        "sendto.partial",
                        &[
                            ("ok", &report.succeeded().to_string()),
                            ("failed", &report.failed().to_string()),
                            ("dest", &dest),
                        ],
                    )
                )
            };
        let dest_is_current = destination.dir == self.tab_ref().current;
        self.send_to_dlg = None;
        if dest_is_current {
            self.reload();
        }
        self.tab().status = status;
    }

    fn send_to_rect(dlg: &SendToDlg, w: f32, h: f32) -> Rect {
        let bw = 560.0f32.min(w - 40.0);
        let rows = dlg.rows.len().min(SEND_TO_VISIBLE) as f32;
        let error_h = if dlg.error.is_some() { 44.0 } else { 0.0 };
        let bh = 84.0 + error_h + rows * SEND_TO_ROW_H + 84.0;
        Rect::new((w - bw) / 2.0, ((h - bh) / 2.0).max(16.0), bw, bh)
    }

    fn send_to_rows_top(dlg: &SendToDlg, r: Rect) -> f32 {
        r.top() + 84.0 + if dlg.error.is_some() { 44.0 } else { 0.0 }
    }

    fn send_to_row_rect(dlg: &SendToDlg, r: Rect, visible_row: usize) -> Rect {
        Rect::new(
            r.left() + 16.0,
            Self::send_to_rows_top(dlg, r) + visible_row as f32 * SEND_TO_ROW_H,
            r.width() - 32.0,
            SEND_TO_ROW_H - 4.0,
        )
    }

    fn send_to_add_rect(r: Rect) -> Rect {
        Rect::new(r.left() + 24.0, r.bottom() - 78.0, r.width() - 48.0, 30.0)
    }

    pub(crate) fn draw_send_to(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.send_to_dlg else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x6600_0000));
        let r = Self::send_to_rect(dlg, w, h);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 8.0),
            24.0,
            Color::from_argb_u32(0x3800_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        let title = i18n::tf("sendto.title", &[("count", &dlg.sources.len().to_string())]);
        text.draw(
            p,
            &text.fit(&title, 18.0, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 40.0,
            18.0,
            t.text,
        );
        let names: Vec<String> = dlg
            .sources
            .iter()
            .take(3)
            .map(|source| {
                source
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| source.display().to_string())
            })
            .collect();
        let subtitle = if dlg.sources.len() > names.len() {
            format!("{}, …", names.join(", "))
        } else {
            names.join(", ")
        };
        text.draw(
            p,
            &text.fit(&subtitle, 12.5, r.width() - 48.0),
            r.left() + 24.0,
            r.top() + 64.0,
            12.5,
            t.text_muted,
        );
        if let Some(error) = &dlg.error {
            let banner = Rect::new(r.left() + 16.0, r.top() + 76.0, r.width() - 32.0, 36.0);
            p.rounded_rect(banner, 6.0, t.surface_hover);
            p.border(banner, 6.0, 1.0, t.danger);
            text.draw(
                p,
                &text.fit(error, 12.5, banner.width() - 24.0),
                banner.left() + 12.0,
                banner.center().y + 4.5,
                12.5,
                t.danger,
            );
        }
        let visible = dlg.rows.len().min(SEND_TO_VISIBLE);
        for visible_row in 0..visible {
            let row_index = dlg.scroll + visible_row;
            let Some(row) = dlg.rows.get(row_index) else {
                break;
            };
            let rect = Self::send_to_row_rect(dlg, r, visible_row);
            if row_index == dlg.selected {
                p.rounded_rect(rect, 6.0, t.surface_selected);
                p.border(rect, 6.0, 1.0, t.accent);
            }
            let label_color = if row.available { t.text } else { t.text_faint };
            text.draw(
                p,
                &text.fit(&row.label, 14.0, rect.width() - 32.0),
                rect.left() + 16.0,
                rect.top() + 20.0,
                14.0,
                label_color,
            );
            text.draw(
                p,
                &text.fit(&row.sub, 11.5, rect.width() - 32.0),
                rect.left() + 16.0,
                rect.top() + 37.0,
                11.5,
                t.text_muted,
            );
        }
        let add_rect = Self::send_to_add_rect(r);
        text.draw(
            p,
            &text.fit(&i18n::t("sendto.add_current"), 12.5, add_rect.width()),
            add_rect.left(),
            add_rect.center().y + 4.5,
            12.5,
            t.accent,
        );
        text.draw(
            p,
            &text.fit(&i18n::t("sendto.hint"), 11.5, r.width() - 48.0),
            r.left() + 24.0,
            r.bottom() - 20.0,
            11.5,
            t.text_faint,
        );
    }

    pub(crate) fn send_to_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.send_to_dlg else {
            return false;
        };
        let r = Self::send_to_rect(dlg, w, h);
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.send_to_dlg = None;
            return true;
        }
        if Self::send_to_add_rect(r).contains(pt) {
            self.send_to_add_current();
            return true;
        }
        let visible = dlg.rows.len().min(SEND_TO_VISIBLE);
        for visible_row in 0..visible {
            if Self::send_to_row_rect(dlg, r, visible_row).contains(pt) {
                let row = dlg.scroll + visible_row;
                self.choose_send_to(row);
                return true;
            }
        }
        true
    }

    pub(crate) fn send_to_key(&mut self, key: Key, _mods: Modifiers) -> bool {
        if self.send_to_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => self.send_to_dlg = None,
            Key::Enter => {
                let row = self.send_to_dlg.as_ref().map(|d| d.selected).unwrap_or(0);
                self.choose_send_to(row);
            }
            Key::Up | Key::Down => {
                if let Some(dlg) = &mut self.send_to_dlg {
                    if !dlg.rows.is_empty() {
                        dlg.selected = if key == Key::Up {
                            dlg.selected.saturating_sub(1)
                        } else {
                            (dlg.selected + 1).min(dlg.rows.len() - 1)
                        };
                        dlg.clamp_selection();
                    }
                }
            }
            Key::Char('a') | Key::Char('A') => self.send_to_add_current(),
            Key::Delete => self.send_to_remove_selected(),
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-send-to-ui-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn row(label: &str, kind: crabby_core::SendToKind, dir: PathBuf, custom: bool) -> SendToRow {
        SendToRow {
            label: label.to_string(),
            sub: dir.display().to_string(),
            kind,
            dir,
            custom,
            available: true,
        }
    }

    #[test]
    fn dialog_keyboard_add_remove_and_execute_copy() {
        let root = temp_dir("keys");
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let source = root.join("report.txt");
        std::fs::write(&source, b"report").unwrap();

        let mut app = App::new();
        app.send_to_custom = crabby_core::CustomDestinations::new();
        app.send_to_custom_path = root.join("send-to.txt");
        app.send_to_dlg = Some(SendToDlg {
            sources: vec![source.clone()],
            current_dir: root.clone(),
            rows: vec![row(
                "Documents",
                crabby_core::SendToKind::Copy,
                dest.clone(),
                false,
            )],
            selected: 0,
            scroll: 0,
            error: None,
        });

        // A adds the current folder as a custom destination,
        // persisted to the store sidecar.
        assert!(app.send_to_key(Key::Char('a'), Modifiers::default()));
        assert_eq!(app.send_to_custom.len(), 1);
        assert!(app.send_to_custom_path.exists());
        let dlg = app.send_to_dlg.as_ref().unwrap();
        assert!(dlg.rows[dlg.selected].custom);

        // Delete removes the custom row again.
        assert!(app.send_to_key(Key::Delete, Modifiers::default()));
        assert!(app.send_to_custom.is_empty());

        // Enter on the copy row executes and closes. (Reset
        // the rows first: add/remove rebuilt them from the real
        // places/volumes, which the test must not execute.)
        if let Some(dlg) = &mut app.send_to_dlg {
            dlg.rows = vec![row(
                "Documents",
                crabby_core::SendToKind::Copy,
                dest.clone(),
                false,
            )];
            dlg.selected = 0;
            dlg.scroll = 0;
        }
        assert!(app.send_to_key(Key::Enter, Modifiers::default()));
        assert!(app.send_to_dlg.is_none());
        assert_eq!(std::fs::read(dest.join("report.txt")).unwrap(), b"report");

        // Escape closes without sending.
        app.send_to_dlg = Some(SendToDlg {
            sources: vec![source],
            current_dir: root.clone(),
            rows: vec![row("Documents", crabby_core::SendToKind::Copy, dest, false)],
            selected: 0,
            scroll: 0,
            error: None,
        });
        assert!(app.send_to_key(Key::Escape, Modifiers::default()));
        assert!(app.send_to_dlg.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dialog_renders_in_light_dark_and_glass() {
        let root = temp_dir("render");
        let mut app = App::new();
        app.send_to_dlg = Some(SendToDlg {
            sources: vec![root.join("report.txt"), root.join("photo.jpg")],
            current_dir: root.clone(),
            rows: vec![
                row(
                    "Desktop (create shortcut)",
                    crabby_core::SendToKind::Shortcut,
                    root.join("Desktop"),
                    false,
                ),
                row(
                    "Documents",
                    crabby_core::SendToKind::Copy,
                    root.join("Documents"),
                    false,
                ),
                row(
                    "Compressed folder",
                    crabby_core::SendToKind::Compressed,
                    root.clone(),
                    false,
                ),
                row(
                    "Mail recipient",
                    crabby_core::SendToKind::MailDraft,
                    root.clone(),
                    false,
                ),
            ],
            selected: 1,
            scroll: 0,
            error: None,
        });
        let text = TextRenderer {
            font: load_font(),
            mono: load_mono_font(),
            cache: RefCell::new(HashMap::new()),
            mono_cache: RefCell::new(HashMap::new()),
            width_cache: RefCell::new(HashMap::new()),
            ascii_ok: RefCell::new(None),
            fallback: RefCell::new(None),
            glyph_cache: RefCell::new(HashMap::new()),
        };
        let mut renders = Vec::new();
        for theme in [Theme::light(), Theme::dark(), Theme::glass()] {
            app.theme = theme;
            let mut fb = Framebuffer::new(900, 640);
            {
                let mut painter = Painter::new(&mut fb);
                app.draw_send_to(&mut painter, &text, 900.0, 640.0);
            }
            let pixels: Vec<u32> = fb.pixels().to_vec();
            // Non-blank: more than a handful of distinct colors
            // (scrim, dialog surface, selected row, text).
            let distinct: HashSet<u32> = pixels.iter().copied().collect();
            assert!(distinct.len() > 8, "render looks blank: {distinct:?}");
            renders.push(pixels);
        }
        assert_ne!(renders[0], renders[1], "light and dark must differ");
        assert_ne!(renders[1], renders[2], "dark and glass must differ");
        let _ = std::fs::remove_dir_all(&root);
    }
}
