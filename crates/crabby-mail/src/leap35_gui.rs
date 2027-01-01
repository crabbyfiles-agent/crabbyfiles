//! Mail Leap-35 GUI: sender allow/block list, block
//! candidates, Spam rescue, enforcement sweep.
//!
//! Honesty rules: the list is local only; blocking moves
//! mail to Spam and never deletes, reports or bounces it;
//! every mutation needs a confirming second click that
//! first shows the exact plan; flagged and legal-hold mail
//! is exempt and counted in the notice.

use super::*;

type Row35 = (String, String, String, bool);

/// The exact mutation a confirming second click would
/// apply. Arming is bound to (action, entry): clicking a
/// different footer button or selecting a different row
/// re-arms and shows that action's plan instead of
/// applying it unseen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Armed35 {
    Sender(SenderAction, String),
    Enforce,
}

pub(crate) struct Leap35State {
    pub(crate) selected: usize,
    pub(crate) notice: String,
    pub(crate) armed: Option<Armed35>,
    /// Rows/badge/targets computed when the dialog opens or
    /// after a mutation, never on the draw path: drawing a
    /// frame must not rescan the store.
    pub(crate) rows: Vec<Row35>,
    pub(crate) badge: String,
    /// Entry each row acts on (sender entry or candidate
    /// address); empty for the enforcement dialog.
    pub(crate) targets: Vec<String>,
}

impl Leap35State {
    fn new(notice: String) -> Leap35State {
        Leap35State {
            selected: 0,
            notice,
            armed: None,
            rows: Vec::new(),
            badge: String::new(),
            targets: Vec::new(),
        }
    }

    /// True only when this exact (action, entry) was armed
    /// by the previous click; otherwise arms it and returns
    /// false so the caller shows its plan.
    fn arm_or_confirmed(&mut self, action: SenderAction, entry: &str) -> bool {
        let want = Armed35::Sender(action, entry.to_string());
        if self.armed.as_ref() == Some(&want) {
            true
        } else {
            self.armed = Some(want);
            false
        }
    }
}

pub(crate) enum Leap35Dialog {
    Senders(Box<Leap35State>),
    Block(Box<Leap35State>),
    Rescue(Box<Leap35State>),
    Enforce(Box<Leap35State>),
}

impl Leap35Dialog {
    pub(crate) fn state_mut(&mut self) -> &mut Leap35State {
        match self {
            Leap35Dialog::Senders(s)
            | Leap35Dialog::Block(s)
            | Leap35Dialog::Rescue(s)
            | Leap35Dialog::Enforce(s) => s,
        }
    }
    fn footer_count(&self) -> usize {
        3
    }
}

// ---------- sidebar doors (row under Leap-34) ----------

pub(crate) fn leap35_door_rects(app: &App, l: &Layout) -> [Rect; 4] {
    let above = leap34_door_rects(app, l);
    let m = sidebar_metrics(app, l);
    let y = above[0].bottom() + m.mini_gap;
    [
        Rect::new(above[0].x(), y, above[0].width(), m.mini_h),
        Rect::new(above[1].x(), y, above[1].width(), m.mini_h),
        Rect::new(above[2].x(), y, above[2].width(), m.mini_h),
        Rect::new(above[3].x(), y, above[3].width(), m.mini_h),
    ]
}

pub(crate) fn draw_leap35_doors(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    for (btn, key) in leap35_door_rects(app, l).iter().zip([
        "senders_door",
        "senderblock_door",
        "senderrescue_door",
        "senderenforce_door",
    ]) {
        p.rounded_rect(
            *btn,
            10.0,
            if btn.contains(app.hover) {
                Color::WHITE.with_alpha(30)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(*btn, 10.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &text.fit(app.t(key), 9.5, btn.width() - 4.0),
            btn.center().x,
            btn.y() + btn.height() - 5.0,
            9.5,
            NAVY_TEXT,
        );
    }
}

// ---------- App actions ----------

impl App {
    fn leap35_open(&mut self, dialog: Leap35Dialog) {
        self.leap35 = Some(dialog);
        self.leap35_refresh();
        self.leap34 = None;
        self.leap33 = None;
        self.leap32 = None;
        self.leap31 = None;
        self.leap30 = None;
    }

    pub(crate) fn open_senders(&mut self) {
        self.leap35_open(Leap35Dialog::Senders(Box::new(Leap35State::new(
            "Allowed and blocked senders with live matching counts. Removing an entry never moves mail.".into(),
        ))));
    }
    pub(crate) fn open_sender_block(&mut self) {
        self.leap35_open(Leap35Dialog::Block(Box::new(Leap35State::new(
            "Frequent Inbox senders. Blocking shows the exact plan first, then moves existing mail to Spam.".into(),
        ))));
    }
    pub(crate) fn open_sender_rescue(&mut self) {
        self.leap35_open(Leap35Dialog::Rescue(Box::new(Leap35State::new(
            "Senders in Spam. Allowing shows the exact plan first, then rescues their mail to the Inbox.".into(),
        ))));
    }
    pub(crate) fn open_sender_enforce(&mut self) {
        self.leap35_open(Leap35Dialog::Enforce(Box::new(Leap35State::new(
            "Enforcement sweep preview over stored mail. Applying needs confirmation and deletes nothing.".into(),
        ))));
    }

    fn seed_demo_sender_list(&mut self) {
        // Render/demo seed only: two labelled demo entries so
        // the list, counts and sweep preview are visible.
        let _ = apply_sender_action(
            &mut self.store,
            SenderAction::Block,
            "offers@example.com",
            false,
        );
        let _ = apply_sender_action(
            &mut self.store,
            SenderAction::Allow,
            "maya@example.com",
            false,
        );
    }
    pub(crate) fn seed_demo_senders(&mut self) {
        self.seed_demo_sender_list();
        self.open_senders();
        if let Some(dialog) = &mut self.leap35 {
            dialog.state_mut().notice =
                "Screenshot demo: allowed/blocked senders with matching counts; local list only, nothing reported."
                    .into();
        }
    }
    pub(crate) fn seed_demo_sender_block(&mut self) {
        self.seed_demo_sender_list();
        self.open_sender_block();
        if let Some(dialog) = &mut self.leap35 {
            dialog.state_mut().notice =
                "Screenshot demo: block candidates from frequent Inbox senders; plan shown before any move."
                    .into();
        }
    }
    pub(crate) fn seed_demo_sender_rescue(&mut self) {
        self.seed_demo_sender_list();
        self.open_sender_rescue();
        if let Some(dialog) = &mut self.leap35 {
            dialog.state_mut().notice =
                "Screenshot demo: Spam senders who can be allowed and rescued to the Inbox.".into();
        }
    }
    pub(crate) fn seed_demo_sender_enforce(&mut self) {
        self.seed_demo_sender_list();
        self.open_sender_enforce();
        if let Some(dialog) = &mut self.leap35 {
            dialog.state_mut().notice =
                "Screenshot demo: enforcement sweep preview; flagged/legal-hold mail exempt."
                    .into();
        }
    }

    /// Recompute cached rows outside the draw path (dialog
    /// open and after each mutation).
    fn leap35_refresh(&mut self) {
        let Some(dialog) = &self.leap35 else { return };
        let (rows, badge, targets) = compute_rows35(&self.store, dialog);
        if let Some(dialog) = &mut self.leap35 {
            let state = dialog.state_mut();
            state.rows = rows;
            state.badge = badge;
            state.targets = targets;
            if state.selected >= state.rows.len() {
                state.selected = 0;
            }
        }
    }

    fn leap35_notice(&mut self, notice: String) {
        if let Some(dialog) = &mut self.leap35 {
            dialog.state_mut().notice = notice;
        }
    }
}

// ---------- dialog shell ----------

fn card35(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn shell35(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    title_key: &'static str,
    hint_key: &'static str,
    badge: &str,
) -> Rect {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = card35(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        app.t(title_key),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw_right(
        p,
        &text.fit(badge, 12.0, 420.0),
        card.right() - 28.0,
        card.y() + 42.0,
        12.0,
        BRAND,
    );
    let mut hy = card.y() + 68.0;
    for line in text
        .wrap(app.t(hint_key), 12.5, card.width() - 56.0)
        .iter()
        .take(3)
    {
        text.draw(p, line, card.x() + 28.0, hy, 12.5, t.text_muted);
        hy += 18.0;
    }
    card
}

fn footer35_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
    (0..count)
        .map(|i| Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0))
        .collect()
}

fn row35_rect(card: Rect, i: usize) -> Rect {
    Rect::new(
        card.x() + 28.0,
        card.y() + 132.0 + i as f32 * 54.0,
        card.width() - 56.0,
        48.0,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_row35(
    app: &App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    title: &str,
    detail: &str,
    badge: &str,
    selected: bool,
    warn: bool,
) {
    let t = &app.theme;
    p.rounded_rect(r, 10.0, if selected { t.control } else { t.dialog_card() });
    p.border(
        r,
        10.0,
        if selected { 1.6 } else { 1.0 },
        if selected {
            BRAND
        } else if warn {
            t.danger
        } else {
            t.border
        },
    );
    let badge_w = if badge.is_empty() {
        0.0
    } else {
        text.width(badge, 11.0) + 28.0
    };
    text.draw_bold(
        p,
        &text.fit(title, 13.5, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 20.0,
        13.5,
        t.text,
    );
    text.draw(
        p,
        &text.fit(detail, 12.0, r.width() - 28.0 - badge_w),
        r.x() + 14.0,
        r.y() + 38.0,
        12.0,
        t.text_muted,
    );
    if !badge.is_empty() {
        let lw = text.width(badge, 11.0) + 16.0;
        pill(
            text,
            p,
            badge,
            r.right() - 12.0 - lw,
            r.center().y,
            if warn { t.danger } else { BRAND },
            Color::WHITE,
        );
    }
}

fn draw_notice35(app: &App, text: &Text, p: &mut Painter, card: Rect, notice: &str) {
    let t = &app.theme;
    let mut ny = card.bottom() - 118.0;
    for line in text.wrap(notice, 12.5, card.width() - 56.0).iter().take(3) {
        text.draw(p, line, card.x() + 28.0, ny, 12.5, t.text);
        ny += 18.0;
    }
}

fn draw_footer35(app: &App, text: &Text, p: &mut Painter, card: Rect, labels: &[String]) {
    for (i, r) in footer35_rects(card, labels.len()).iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&labels[i], 12.5, r.width() - 14.0),
            if i == 0 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn compute_rows35(store: &MailStore, dialog: &Leap35Dialog) -> (Vec<Row35>, String, Vec<String>) {
    match dialog {
        Leap35Dialog::Senders(_) => {
            let entries = sender_entries(store);
            let badge = format!("{} entr(ies)", entries.len());
            let mut rows: Vec<Row35> = entries
                .iter()
                .take(6)
                .map(|e| {
                    (
                        crate::leap35::clean(&e.entry, 254),
                        format!(
                            "{} {} | {} matching, {} Inbox, {} Spam, {} unread",
                            if e.allowed { "allow" } else { "block" },
                            e.scope,
                            e.matching,
                            e.inbox,
                            e.spam,
                            e.unread
                        ),
                        if e.allowed {
                            "allowed".into()
                        } else {
                            "blocked".into()
                        },
                        !e.allowed,
                    )
                })
                .collect();
            let targets: Vec<String> = entries.iter().take(6).map(|e| e.entry.clone()).collect();
            if rows.is_empty() {
                rows.push((
                    "No allowed or blocked senders yet".into(),
                    "Use Block to add a frequent Inbox sender, or Rescue to allow a Spam sender."
                        .into(),
                    "empty".into(),
                    false,
                ));
            }
            (rows, badge, targets)
        }
        Leap35Dialog::Block(_) => {
            let candidates = block_candidates(store, 6);
            let badge = format!("{} candidate(s)", candidates.len());
            let mut rows: Vec<Row35> = candidates
                .iter()
                .map(|c| {
                    (
                        if c.name.is_empty() {
                            crate::leap35::clean(&c.email, 320)
                        } else {
                            format!(
                                "{} <{}>",
                                crate::leap35::clean(&c.name, 80),
                                crate::leap35::clean(&c.email, 320)
                            )
                        },
                        format!(
                            "{} Inbox message(s), {} unread, currently {}",
                            c.messages, c.unread, c.verdict
                        ),
                        format!("{} msg", c.messages),
                        c.unread >= 3,
                    )
                })
                .collect();
            let targets: Vec<String> = candidates.iter().map(|c| c.email.clone()).collect();
            if rows.is_empty() {
                rows.push((
                    "No block candidates".into(),
                    "No unblocked Inbox senders to list.".into(),
                    "empty".into(),
                    false,
                ));
            }
            (rows, badge, targets)
        }
        Leap35Dialog::Rescue(_) => {
            let candidates = rescue_candidates(store, 6);
            let badge = format!("{} in Spam", candidates.len());
            let mut rows: Vec<Row35> = candidates
                .iter()
                .map(|c| {
                    (
                        if c.name.is_empty() {
                            crate::leap35::clean(&c.email, 320)
                        } else {
                            format!(
                                "{} <{}>",
                                crate::leap35::clean(&c.name, 80),
                                crate::leap35::clean(&c.email, 320)
                            )
                        },
                        format!(
                            "{} Spam message(s), {} unread, currently {}",
                            c.messages, c.unread, c.verdict
                        ),
                        format!("{} msg", c.messages),
                        false,
                    )
                })
                .collect();
            let targets: Vec<String> = candidates.iter().map(|c| c.email.clone()).collect();
            if rows.is_empty() {
                rows.push((
                    "Nothing to rescue".into(),
                    "No unallowed senders are sitting in Spam.".into(),
                    "empty".into(),
                    false,
                ));
            }
            (rows, badge, targets)
        }
        Leap35Dialog::Enforce(_) => {
            let plan = enforcement_plan(store);
            let badge = plan.summary();
            let rows = vec![
                (
                    format!(
                        "{} message(s) would move to Spam",
                        plan.move_to_spam_ids.len()
                    ),
                    "Blocked senders currently in Inbox or a custom folder.".into(),
                    "to Spam".into(),
                    !plan.move_to_spam_ids.is_empty(),
                ),
                (
                    format!(
                        "{} message(s) would be rescued to Inbox",
                        plan.rescue_to_inbox_ids.len()
                    ),
                    "Allowed senders currently in Spam.".into(),
                    "rescue".into(),
                    false,
                ),
                (
                    format!("{} exempt message(s) stay put", plan.exempt_ids.len()),
                    "Flagged or legal-hold mail is never auto-moved.".into(),
                    "exempt".into(),
                    false,
                ),
                (
                    format!("{} unmovable message(s) stay put", plan.unmovable_ids.len()),
                    "Their account has no Spam/Inbox destination folder.".into(),
                    "unmovable".into(),
                    !plan.unmovable_ids.is_empty(),
                ),
                (
                    format!(
                        "{} allow / {} block entries",
                        plan.allowed_entries, plan.blocked_entries
                    ),
                    "New imports are routed by this list; Sent/Drafts/Trash/Archive untouched."
                        .into(),
                    "list".into(),
                    false,
                ),
            ];
            (rows, badge, Vec::new())
        }
    }
}

pub(crate) fn draw_leap35_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let Some(dialog) = &app.leap35 else { return };
    let (title_key, hint_key, state) = match dialog {
        Leap35Dialog::Senders(s) => ("senders_title", "senders_hint", s),
        Leap35Dialog::Block(s) => ("senderblock_title", "senderblock_hint", s),
        Leap35Dialog::Rescue(s) => ("senderrescue_title", "senderrescue_hint", s),
        Leap35Dialog::Enforce(s) => ("senderenforce_title", "senderenforce_hint", s),
    };
    let card = shell35(app, text, p, w, h, title_key, hint_key, &state.badge);
    for (i, (title, detail, row_badge, warn)) in state.rows.iter().take(6).enumerate() {
        draw_row35(
            app,
            text,
            p,
            row35_rect(card, i),
            title,
            detail,
            row_badge,
            i == state.selected,
            *warn,
        );
    }
    draw_notice35(app, text, p, card, &state.notice);
    // Only the armed button is labelled Confirm; the other
    // action button would arm and show its own plan.
    let armed_action = match &state.armed {
        Some(Armed35::Sender(action, _)) => Some(*action),
        _ => None,
    };
    let prefix = |action: SenderAction| {
        if armed_action == Some(action) {
            "Confirm: "
        } else {
            ""
        }
    };
    let labels: Vec<String> = match dialog {
        Leap35Dialog::Senders(_) => vec![
            format!("{}{}", prefix(SenderAction::Remove), app.t("sender_remove")),
            app.t("copy_summary").into(),
            app.t("close").into(),
        ],
        Leap35Dialog::Block(_) => vec![
            format!("{}{}", prefix(SenderAction::Block), app.t("block_sender")),
            format!("{}{}", prefix(SenderAction::Allow), app.t("allow_sender")),
            app.t("close").into(),
        ],
        Leap35Dialog::Rescue(_) => vec![
            format!("{}{}", prefix(SenderAction::Allow), app.t("allow_sender")),
            format!("{}{}", prefix(SenderAction::Block), app.t("block_sender")),
            app.t("close").into(),
        ],
        Leap35Dialog::Enforce(_) => vec![
            format!(
                "{}{}",
                if state.armed == Some(Armed35::Enforce) {
                    "Confirm: "
                } else {
                    ""
                },
                app.t("sender_enforce_apply")
            ),
            app.t("copy_summary").into(),
            app.t("close").into(),
        ],
    };
    draw_footer35(app, text, p, card, &labels);
}

pub(crate) fn click_leap35(app: &mut App, pt: Point, w: f32, h: f32) -> bool {
    if app.leap35.is_none() {
        return false;
    }
    let card = card35(w, h);
    for i in 0..6 {
        if row35_rect(card, i).contains(pt) {
            if let Some(dialog) = &mut app.leap35 {
                let state = dialog.state_mut();
                state.selected = i;
                state.armed = None;
            }
            return true;
        }
    }
    let count = app.leap35.as_ref().map(|d| d.footer_count()).unwrap_or(0);
    for (i, r) in footer35_rects(card, count).iter().enumerate() {
        if r.contains(pt) {
            leap35_action(app, i);
            return true;
        }
    }
    true
}

/// Arm-then-apply bound to (action, entry): the first
/// click on a button shows that action's exact plan and
/// arms only it; a second click applies only when the
/// armed action and entry match exactly. Clicking the
/// other action button re-arms and shows its plan.
fn leap35_confirm_or_apply(app: &mut App, action: SenderAction, entry: &str) {
    let plan = match plan_sender_action(&app.store, action, entry) {
        Ok(plan) => plan,
        Err(e) => {
            if let Some(dialog) = &mut app.leap35 {
                dialog.state_mut().armed = None;
            }
            app.leap35_notice(e);
            return;
        }
    };
    let confirmed = match &mut app.leap35 {
        Some(dialog) => dialog.state_mut().arm_or_confirmed(action, &plan.entry),
        None => return,
    };
    if !confirmed {
        app.leap35_notice(format!(
            "{} Click the same button again to apply. Nothing is deleted or reported.",
            plan.summary()
        ));
        return;
    }
    match apply_sender_action(&mut app.store, action, &plan.entry, true) {
        Ok(report) => {
            if let Some(dialog) = &mut app.leap35 {
                let state = dialog.state_mut();
                state.armed = None;
                state.selected = 0;
            }
            app.save();
            app.leap35_refresh();
            app.leap35_notice(report.summary());
        }
        Err(e) => {
            if let Some(dialog) = &mut app.leap35 {
                dialog.state_mut().armed = None;
            }
            app.leap35_notice(e);
        }
    }
}

fn leap35_action(app: &mut App, i: usize) {
    let (selected, target) = match &app.leap35 {
        Some(d) => {
            let s = match d {
                Leap35Dialog::Senders(s)
                | Leap35Dialog::Block(s)
                | Leap35Dialog::Rescue(s)
                | Leap35Dialog::Enforce(s) => s,
            };
            (s.selected, s.targets.get(s.selected).cloned())
        }
        None => return,
    };
    let _ = selected;
    if i == 2 {
        app.leap35 = None;
        return;
    }
    match &app.leap35 {
        Some(Leap35Dialog::Senders(_)) => {
            if i == 1 {
                let mut text = sender_list_summary(&app.store);
                for row in sender_entries(&app.store).iter().take(50) {
                    text.push_str(&format!("\n{}", row.summary()));
                }
                app.pending_clipboard = Some(text);
                app.leap35_notice("Sender list summary copied.".into());
                return;
            }
            let Some(entry) = target else {
                app.leap35_notice("No sender entry selected.".into());
                return;
            };
            leap35_confirm_or_apply(app, SenderAction::Remove, &entry);
        }
        Some(Leap35Dialog::Block(_)) => {
            let Some(entry) = target else {
                app.leap35_notice("No block candidate selected.".into());
                return;
            };
            let action = if i == 0 {
                SenderAction::Block
            } else {
                SenderAction::Allow
            };
            leap35_confirm_or_apply(app, action, &entry);
        }
        Some(Leap35Dialog::Rescue(_)) => {
            let Some(entry) = target else {
                app.leap35_notice("No rescue candidate selected.".into());
                return;
            };
            let action = if i == 0 {
                SenderAction::Allow
            } else {
                SenderAction::Block
            };
            leap35_confirm_or_apply(app, action, &entry);
        }
        Some(Leap35Dialog::Enforce(_)) => {
            if i == 1 {
                app.pending_clipboard = Some(sender_list_summary(&app.store));
                app.leap35_notice("Enforcement summary copied.".into());
                return;
            }
            let armed = matches!(
                app.leap35.as_ref().map(|d| match d {
                    Leap35Dialog::Senders(s)
                    | Leap35Dialog::Block(s)
                    | Leap35Dialog::Rescue(s)
                    | Leap35Dialog::Enforce(s) => &s.armed,
                }),
                Some(Some(Armed35::Enforce))
            );
            if !armed {
                if let Some(dialog) = &mut app.leap35 {
                    dialog.state_mut().armed = Some(Armed35::Enforce);
                }
                app.leap35_notice(format!(
                    "{} Click Apply sweep again to move that mail. Nothing is deleted.",
                    enforcement_plan(&app.store).summary()
                ));
                return;
            }
            let (moved, rescued, exempt, unmovable) = apply_enforcement(&mut app.store);
            if let Some(dialog) = &mut app.leap35 {
                dialog.state_mut().armed = None;
            }
            app.save();
            app.leap35_refresh();
            app.leap35_notice(format!(
                "Sweep applied: {moved} to Spam, {rescued} rescued to Inbox, {exempt} exempt and {unmovable} unmovable left in place."
            ));
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_is_bound_to_action_and_entry() {
        let mut state = Leap35State::new(String::new());
        // Arm Block, then click Allow: not confirmed, Allow
        // re-arms and its plan must be shown first.
        assert!(!state.arm_or_confirmed(SenderAction::Block, "a@example.com"));
        assert!(!state.arm_or_confirmed(SenderAction::Allow, "a@example.com"));
        // Second Allow click confirms exactly that.
        assert!(state.arm_or_confirmed(SenderAction::Allow, "a@example.com"));
        // Reverse: arm Allow, click Block re-arms.
        assert!(!state.arm_or_confirmed(SenderAction::Block, "a@example.com"));
        assert!(state.arm_or_confirmed(SenderAction::Block, "a@example.com"));
        // Same action, different entry re-arms.
        assert!(!state.arm_or_confirmed(SenderAction::Block, "b@example.com"));
        assert!(state.arm_or_confirmed(SenderAction::Block, "b@example.com"));
    }
}
