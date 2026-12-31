//! Mail Leap-35: sender allow/block list completion.
//!
//! The Leap-3 [`SenderList`] model, its store persistence and
//! the `block_sender` / `allow_sender` / `blocked_senders`
//! chrome strings existed, but nothing ever called
//! `SenderList::verdict` outside triage tests: there was no
//! dialog, no agent verb and no enforcement, so a stored
//! block changed nothing. Leap-35 completes the surface:
//!
//! - entry rows with live matching counts, inbox candidates
//!   worth blocking and Spam senders worth rescuing;
//! - plan/apply for block, allow and remove, with the exact
//!   existing-mail impact previewed before anything moves;
//! - an enforcement sweep over stored mail, and routing of
//!   newly imported mail through `apply_rules` (see
//!   `triage::route_by_sender_list`), which the IMAP and
//!   POP3 import paths already call per new message.
//!
//! Honesty: this is a local list. Blocking never deletes,
//! reports or bounces mail, and never contacts a server;
//! moves go through `MailStore::move_message`, so JMAP mail
//! queues its usual `Email/set` move and other mail moves
//! locally exactly like a manual filing. Flagged mail and
//! mail carrying the `legal-hold` label are exempt from
//! automatic moves and are counted, never silently moved.
//! Sent, Drafts, Outbox, Trash and Archive mail is never
//! touched: the list governs incoming mail only.

use crate::triage::normalize_sender_entry;
use crate::{FolderKind, MailStore, Message, SenderVerdict};
use std::collections::HashMap;

pub const MAX_SENDER_ROWS: usize = 500;

/// True when `msg` must never be auto-moved by the sender
/// list: the user flagged it, or it is under legal hold.
pub fn sender_exempt(msg: &Message) -> bool {
    msg.flags.flagged
        || msg
            .labels
            .iter()
            .any(|l| l.eq_ignore_ascii_case(crate::leap33::LEGAL_HOLD_LABEL))
}

fn folder_kind(store: &MailStore, msg: &Message) -> Option<FolderKind> {
    store.folder(&msg.folder_id).map(|f| f.kind)
}

fn clean(s: &str, max: usize) -> String {
    foundation::text::clean_line(s, max)
}

/// Does a normalized list entry (exact address or bare
/// domain) match this sender address?
pub fn entry_matches(entry: &str, email: &str) -> bool {
    let email = email.trim().to_ascii_lowercase();
    if entry.contains('@') {
        entry == email
    } else {
        email.rsplit('@').next() == Some(entry)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAction {
    Block,
    Allow,
    Remove,
}

impl SenderAction {
    pub fn parse(s: &str) -> Result<SenderAction, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(SenderAction::Block),
            "allow" => Ok(SenderAction::Allow),
            "remove" => Ok(SenderAction::Remove),
            other => Err(format!(
                "unknown sender action {other:?} (block|allow|remove)"
            )),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            SenderAction::Block => "block",
            SenderAction::Allow => "allow",
            SenderAction::Remove => "remove",
        }
    }
}

// ------------------------------------------------------------ entry rows

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderEntryRow {
    pub entry: String,
    pub allowed: bool,
    /// "address" for an exact entry, "domain" for a whole
    /// domain entry.
    pub scope: &'static str,
    /// Stored messages whose sender matches this entry,
    /// whatever the overall verdict (an exact allow inside a
    /// blocked domain still matches the domain row).
    pub matching: usize,
    pub inbox: usize,
    pub spam: usize,
    pub unread: usize,
    pub latest_unix: i64,
}

impl SenderEntryRow {
    pub fn summary(&self) -> String {
        format!(
            "{} {} ({}) - {} matching, {} in Inbox, {} in Spam",
            if self.allowed { "allow" } else { "block" },
            self.entry,
            self.scope,
            self.matching,
            self.inbox,
            self.spam
        )
    }
}

/// Every allow/block entry with live matching counts,
/// allowed entries first, each group in entry order.
pub fn sender_entries(store: &MailStore) -> Vec<SenderEntryRow> {
    let mut rows = Vec::new();
    for (entries, allowed) in [
        (store.sender_list.allowed(), true),
        (store.sender_list.blocked(), false),
    ] {
        for entry in entries {
            let mut row = SenderEntryRow {
                entry: entry.clone(),
                allowed,
                scope: if entry.contains('@') {
                    "address"
                } else {
                    "domain"
                },
                matching: 0,
                inbox: 0,
                spam: 0,
                unread: 0,
                latest_unix: i64::MIN,
            };
            for msg in &store.messages {
                if !entry_matches(entry, &msg.from.email) {
                    continue;
                }
                row.matching += 1;
                match folder_kind(store, msg) {
                    Some(FolderKind::Inbox) | Some(FolderKind::Custom) => row.inbox += 1,
                    Some(FolderKind::Spam) => row.spam += 1,
                    _ => {}
                }
                if !msg.flags.read {
                    row.unread += 1;
                }
                row.latest_unix = row.latest_unix.max(msg.date_unix);
            }
            if row.latest_unix == i64::MIN {
                row.latest_unix = 0;
            }
            rows.push(row);
        }
    }
    rows.truncate(MAX_SENDER_ROWS);
    rows
}

// ------------------------------------------------------------ candidates

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderCandidate {
    pub email: String,
    pub name: String,
    pub messages: usize,
    pub unread: usize,
    pub latest_unix: i64,
    pub verdict: &'static str,
}

impl SenderCandidate {
    pub fn summary(&self) -> String {
        format!(
            "{} - {} message(s), {} unread ({})",
            self.email, self.messages, self.unread, self.verdict
        )
    }
}

fn verdict_str(v: SenderVerdict) -> &'static str {
    match v {
        SenderVerdict::Allowed => "allowed",
        SenderVerdict::Blocked => "blocked",
        SenderVerdict::Neutral => "neutral",
    }
}

fn own_addresses(store: &MailStore) -> Vec<String> {
    store
        .accounts
        .iter()
        .map(|a| a.email.trim().to_ascii_lowercase())
        .collect()
}

fn sender_candidates_in(
    store: &MailStore,
    kinds: &[FolderKind],
    exclude: SenderVerdict,
    limit: usize,
) -> Vec<SenderCandidate> {
    let own = own_addresses(store);
    let mut by_email: HashMap<String, SenderCandidate> = HashMap::new();
    for msg in &store.messages {
        if !matches!(folder_kind(store, msg), Some(k) if kinds.contains(&k)) {
            continue;
        }
        let email = msg.from.email.trim().to_ascii_lowercase();
        if email.is_empty() || own.contains(&email) {
            continue;
        }
        let verdict = store.sender_list.verdict(&email);
        if verdict == exclude {
            continue;
        }
        let row = by_email.entry(email.clone()).or_insert(SenderCandidate {
            email,
            name: clean(msg.from.name.as_deref().unwrap_or(""), 80),
            messages: 0,
            unread: 0,
            latest_unix: i64::MIN,
            verdict: verdict_str(verdict),
        });
        row.messages += 1;
        if !msg.flags.read {
            row.unread += 1;
        }
        row.latest_unix = row.latest_unix.max(msg.date_unix);
        if row.name.is_empty() {
            if let Some(name) = &msg.from.name {
                row.name = clean(name, 80);
            }
        }
    }
    let mut rows: Vec<SenderCandidate> = by_email.into_values().collect();
    rows.sort_by(|a, b| {
        b.messages
            .cmp(&a.messages)
            .then(b.unread.cmp(&a.unread))
            .then(b.latest_unix.cmp(&a.latest_unix))
            .then(a.email.cmp(&b.email))
    });
    rows.truncate(limit.min(MAX_SENDER_ROWS));
    rows
}

/// Frequent Inbox/Custom senders who are not already
/// blocked: the block-candidate list. Own account addresses
/// never appear.
pub fn block_candidates(store: &MailStore, limit: usize) -> Vec<SenderCandidate> {
    sender_candidates_in(
        store,
        &[FolderKind::Inbox, FolderKind::Custom],
        SenderVerdict::Blocked,
        limit,
    )
}

/// Senders sitting in Spam who are not already allowed:
/// the rescue list.
pub fn rescue_candidates(store: &MailStore, limit: usize) -> Vec<SenderCandidate> {
    sender_candidates_in(store, &[FolderKind::Spam], SenderVerdict::Allowed, limit)
}

// ------------------------------------------------------------ plan / apply

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderPlan {
    pub action: SenderAction,
    /// Normalized entry the action would store.
    pub entry: String,
    /// The list already says exactly this; applying changes
    /// no list state (existing-mail moves may still apply).
    pub already: bool,
    pub would_move_to_spam: usize,
    pub would_rescue_to_inbox: usize,
    /// Matching mail exempt from automatic moves (flagged
    /// or legal-hold).
    pub exempt: usize,
    /// Mail matching a block entry that an allow entry
    /// protects (exact allow beats domain block, and the
    /// reverse), so it would stay where it is.
    pub protected: usize,
    pub warnings: Vec<String>,
}

impl SenderPlan {
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} {}: {} to Spam, {} rescued to Inbox, {} exempt, {} protected",
            self.action.as_str(),
            self.entry,
            self.would_move_to_spam,
            self.would_rescue_to_inbox,
            self.exempt,
            self.protected
        );
        if self.already {
            out.push_str(" (already listed)");
        }
        for warning in &self.warnings {
            out.push_str("; ");
            out.push_str(warning);
        }
        out
    }
}

fn hypothetical_list(store: &MailStore, action: SenderAction, entry: &str) -> crate::SenderList {
    let mut list = store.sender_list.clone();
    match action {
        SenderAction::Block => {
            list.remove(entry);
            list.block(entry);
        }
        SenderAction::Allow => {
            list.remove(entry);
            list.allow(entry);
        }
        SenderAction::Remove => {
            list.remove(entry);
        }
    }
    list
}

/// Preview one block/allow/remove without changing
/// anything. Refuses malformed entries and blocking your
/// own account address by name.
pub fn plan_sender_action(
    store: &MailStore,
    action: SenderAction,
    entry: &str,
) -> Result<SenderPlan, String> {
    let entry = normalize_sender_entry(entry).ok_or_else(|| {
        format!(
            "invalid sender entry {entry:?} (an address like name@example.com or a domain like example.com)"
        )
    })?;
    if action == SenderAction::Block && own_addresses(store).contains(&entry) {
        return Err(format!(
            "refused: {entry} is your own account address; blocking it would junk mail you send yourself"
        ));
    }
    let in_allow = store.sender_list.allowed().binary_search(&entry).is_ok();
    let in_block = store.sender_list.blocked().binary_search(&entry).is_ok();
    let already = match action {
        SenderAction::Block => in_block && !in_allow,
        SenderAction::Allow => in_allow && !in_block,
        SenderAction::Remove => !in_allow && !in_block,
    };
    let mut warnings = Vec::new();
    if action == SenderAction::Block && !entry.contains('@') {
        let own_domain = own_addresses(store)
            .iter()
            .any(|a| a.rsplit('@').next() == Some(entry.as_str()));
        if own_domain {
            warnings.push(
                "this domain includes your own account address; exact allows still win".to_string(),
            );
        }
        warnings.push("a domain block covers every sender at the domain".to_string());
    }
    if action != SenderAction::Remove
        && !already
        && store.sender_list.len() >= crate::triage::MAX_SENDER_RULES
        && !in_allow
        && !in_block
    {
        return Err(format!(
            "sender list is full ({} entries); remove one first",
            crate::triage::MAX_SENDER_RULES
        ));
    }
    let list = hypothetical_list(store, action, &entry);
    let mut plan = SenderPlan {
        action,
        entry: entry.clone(),
        already,
        would_move_to_spam: 0,
        would_rescue_to_inbox: 0,
        exempt: 0,
        protected: 0,
        warnings,
    };
    if action == SenderAction::Remove {
        // Removing an entry never moves mail by itself.
        return Ok(plan);
    }
    for msg in &store.messages {
        if !entry_matches(&entry, &msg.from.email) {
            continue;
        }
        let verdict = list.verdict(&msg.from.email);
        match (action, verdict, folder_kind(store, msg)) {
            (
                SenderAction::Block,
                SenderVerdict::Blocked,
                Some(FolderKind::Inbox) | Some(FolderKind::Custom),
            ) => {
                if sender_exempt(msg) {
                    plan.exempt += 1;
                } else {
                    plan.would_move_to_spam += 1;
                }
            }
            (SenderAction::Block, SenderVerdict::Allowed, _) => plan.protected += 1,
            (SenderAction::Allow, SenderVerdict::Allowed, Some(FolderKind::Spam)) => {
                if sender_exempt(msg) {
                    plan.exempt += 1;
                } else {
                    plan.would_rescue_to_inbox += 1;
                }
            }
            (SenderAction::Allow, SenderVerdict::Blocked, _) => plan.protected += 1,
            _ => {}
        }
    }
    Ok(plan)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderApplyReport {
    pub action: SenderAction,
    pub entry: String,
    pub list_changed: bool,
    pub moved_to_spam: usize,
    pub rescued_to_inbox: usize,
    pub exempt: usize,
}

impl SenderApplyReport {
    pub fn summary(&self) -> String {
        format!(
            "{} {}: list {}, {} moved to Spam, {} rescued to Inbox, {} exempt left in place",
            self.action.as_str(),
            self.entry,
            if self.list_changed {
                "updated"
            } else {
                "unchanged"
            },
            self.moved_to_spam,
            self.rescued_to_inbox,
            self.exempt
        )
    }
}

fn move_matching(
    store: &mut MailStore,
    entry: &str,
    want: SenderVerdict,
    from_kinds: &[FolderKind],
    dest: FolderKind,
) -> (usize, usize) {
    let ids: Vec<(String, String)> = store
        .messages
        .iter()
        .filter(|m| {
            entry_matches(entry, &m.from.email)
                && store.sender_list.verdict(&m.from.email) == want
                && matches!(folder_kind(store, m), Some(k) if from_kinds.contains(&k))
        })
        .map(|m| (m.id.clone(), m.account_id.clone()))
        .collect();
    let mut moved = 0;
    let mut exempt = 0;
    for (id, account_id) in ids {
        if store.message(&id).is_some_and(sender_exempt) {
            exempt += 1;
            continue;
        }
        if let Some(dest_id) = store.system_folder(&account_id, dest).map(|f| f.id.clone()) {
            if store.move_message(&id, &dest_id) {
                moved += 1;
            }
        }
    }
    (moved, exempt)
}

/// Apply one block/allow/remove. With `move_existing`, the
/// previewed existing-mail moves happen in the same step;
/// without it only the list changes and future imports are
/// routed. Removing an entry never moves mail.
pub fn apply_sender_action(
    store: &mut MailStore,
    action: SenderAction,
    entry: &str,
    move_existing: bool,
) -> Result<SenderApplyReport, String> {
    let plan = plan_sender_action(store, action, entry)?;
    let entry = plan.entry.clone();
    let before = store.sender_list.serialize();
    match action {
        SenderAction::Block => {
            store.sender_list.remove(&entry);
            if !store.sender_list.block(&entry) {
                return Err(format!("sender list refused block entry {entry}"));
            }
        }
        SenderAction::Allow => {
            store.sender_list.remove(&entry);
            if !store.sender_list.allow(&entry) {
                return Err(format!("sender list refused allow entry {entry}"));
            }
        }
        SenderAction::Remove => {
            store.sender_list.remove(&entry);
        }
    }
    let mut report = SenderApplyReport {
        action,
        entry: entry.clone(),
        list_changed: store.sender_list.serialize() != before,
        moved_to_spam: 0,
        rescued_to_inbox: 0,
        exempt: 0,
    };
    if move_existing {
        match action {
            SenderAction::Block => {
                let (moved, exempt) = move_matching(
                    store,
                    &entry,
                    SenderVerdict::Blocked,
                    &[FolderKind::Inbox, FolderKind::Custom],
                    FolderKind::Spam,
                );
                report.moved_to_spam = moved;
                report.exempt = exempt;
            }
            SenderAction::Allow => {
                let (moved, exempt) = move_matching(
                    store,
                    &entry,
                    SenderVerdict::Allowed,
                    &[FolderKind::Spam],
                    FolderKind::Inbox,
                );
                report.rescued_to_inbox = moved;
                report.exempt = exempt;
            }
            SenderAction::Remove => {}
        }
    }
    Ok(report)
}

// ------------------------------------------------------------ enforcement

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnforcementPlan {
    pub move_to_spam_ids: Vec<String>,
    pub rescue_to_inbox_ids: Vec<String>,
    pub exempt_ids: Vec<String>,
    pub allowed_entries: usize,
    pub blocked_entries: usize,
}

impl EnforcementPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} allow / {} block entries: {} to Spam, {} rescued to Inbox, {} exempt",
            self.allowed_entries,
            self.blocked_entries,
            self.move_to_spam_ids.len(),
            self.rescue_to_inbox_ids.len(),
            self.exempt_ids.len()
        )
    }
}

/// What a full enforcement sweep over stored mail would
/// move, without moving anything.
pub fn enforcement_plan(store: &MailStore) -> EnforcementPlan {
    let mut plan = EnforcementPlan {
        allowed_entries: store.sender_list.allowed().len(),
        blocked_entries: store.sender_list.blocked().len(),
        ..Default::default()
    };
    for msg in &store.messages {
        let verdict = store.sender_list.verdict(&msg.from.email);
        let kind = folder_kind(store, msg);
        let wants_move = match (verdict, kind) {
            (SenderVerdict::Blocked, Some(FolderKind::Inbox) | Some(FolderKind::Custom)) => {
                Some(true)
            }
            (SenderVerdict::Allowed, Some(FolderKind::Spam)) => Some(false),
            _ => None,
        };
        match wants_move {
            Some(_) if sender_exempt(msg) => plan.exempt_ids.push(msg.id.clone()),
            Some(true) => plan.move_to_spam_ids.push(msg.id.clone()),
            Some(false) => plan.rescue_to_inbox_ids.push(msg.id.clone()),
            None => {}
        }
    }
    plan
}

/// Run the enforcement sweep. Returns
/// (moved to Spam, rescued to Inbox, exempt left in place).
/// Idempotent: a second sweep moves nothing.
pub fn apply_enforcement(store: &mut MailStore) -> (usize, usize, usize) {
    let plan = enforcement_plan(store);
    let mut moved = 0;
    let mut rescued = 0;
    for (ids, dest, counter) in [
        (&plan.move_to_spam_ids, FolderKind::Spam, &mut moved),
        (&plan.rescue_to_inbox_ids, FolderKind::Inbox, &mut rescued),
    ] {
        for id in ids {
            let Some(account_id) = store.message(id).map(|m| m.account_id.clone()) else {
                continue;
            };
            if let Some(dest_id) = store.system_folder(&account_id, dest).map(|f| f.id.clone()) {
                if store.move_message(id, &dest_id) {
                    *counter += 1;
                }
            }
        }
    }
    (moved, rescued, plan.exempt_ids.len())
}

pub fn sender_list_summary(store: &MailStore) -> String {
    enforcement_plan(store).summary()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_mailbox, Address, Flags};

    fn store_with() -> (MailStore, String, String, String) {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let acct = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acct, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let spam = store
            .system_folder(&acct, FolderKind::Spam)
            .unwrap()
            .id
            .clone();
        let sent = store
            .system_folder(&acct, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        let base = store.messages[0].clone();
        let mk = |id: &str, folder: &str, from: &str, date: i64| {
            let mut m = base.clone();
            m.id = id.into();
            m.folder_id = folder.into();
            m.from = Address::new(None, from);
            m.subject = format!("Subject {id}");
            m.date_unix = date;
            m.flags = Flags::default();
            m.labels.clear();
            m.attachments.clear();
            m
        };
        let mut flagged = mk("flagged", &inbox, "spam@junk.example", now);
        flagged.flags.flagged = true;
        let mut held = mk("held", &inbox, "spam@junk.example", now);
        held.labels.push(crate::leap33::LEGAL_HOLD_LABEL.into());
        store.messages = vec![
            mk("a", &inbox, "spam@junk.example", now),
            mk("b", &inbox, "other@junk.example", now - 10),
            mk("friend", &inbox, "friend@junk.example", now - 20),
            flagged,
            held,
            mk("rescue", &spam, "pal@good.example", now - 30),
            mk("stillspam", &spam, "spam@junk.example", now - 40),
            mk("sentcopy", &sent, "spam@junk.example", now - 50),
        ];
        (store, inbox, spam, sent)
    }

    fn kind_of(store: &MailStore, id: &str) -> Option<FolderKind> {
        store
            .message(id)
            .and_then(|m| store.folder(&m.folder_id).map(|f| f.kind))
    }

    #[test]
    fn block_domain_plan_apply_and_allow_protects() {
        let (mut store, _inbox, _spam, _sent) = store_with();
        // Exact allow inside the domain first.
        apply_sender_action(
            &mut store,
            SenderAction::Allow,
            "Friend@Junk.Example",
            false,
        )
        .unwrap();
        let plan = plan_sender_action(&store, SenderAction::Block, "@junk.example").unwrap();
        assert_eq!(plan.entry, "junk.example");
        assert_eq!(plan.would_move_to_spam, 2, "{}", plan.summary());
        assert_eq!(plan.exempt, 2, "flagged + legal-hold");
        assert_eq!(plan.protected, 1, "exact allow beats domain block");
        let report =
            apply_sender_action(&mut store, SenderAction::Block, "junk.example", true).unwrap();
        assert!(report.list_changed);
        assert_eq!(report.moved_to_spam, 2);
        assert_eq!(report.exempt, 2);
        assert_eq!(kind_of(&store, "a"), Some(FolderKind::Spam));
        assert_eq!(kind_of(&store, "b"), Some(FolderKind::Spam));
        assert_eq!(kind_of(&store, "friend"), Some(FolderKind::Inbox));
        assert_eq!(kind_of(&store, "flagged"), Some(FolderKind::Inbox));
        assert_eq!(kind_of(&store, "held"), Some(FolderKind::Inbox));
        assert_eq!(kind_of(&store, "sentcopy"), Some(FolderKind::Sent));
        // Re-applying is a no-op for the list and the moves.
        let again =
            apply_sender_action(&mut store, SenderAction::Block, "junk.example", true).unwrap();
        assert!(!again.list_changed);
        assert_eq!(again.moved_to_spam, 0);
    }

    #[test]
    fn allow_rescues_from_spam_and_remove_never_moves() {
        let (mut store, ..) = store_with();
        let plan = plan_sender_action(&store, SenderAction::Allow, "pal@good.example").unwrap();
        assert_eq!(plan.would_rescue_to_inbox, 1);
        let report =
            apply_sender_action(&mut store, SenderAction::Allow, "pal@good.example", true).unwrap();
        assert_eq!(report.rescued_to_inbox, 1);
        assert_eq!(kind_of(&store, "rescue"), Some(FolderKind::Inbox));
        // Block then remove: mail stays in Spam, list empties.
        apply_sender_action(&mut store, SenderAction::Block, "junk.example", true).unwrap();
        assert_eq!(kind_of(&store, "a"), Some(FolderKind::Spam));
        let removed =
            apply_sender_action(&mut store, SenderAction::Remove, "junk.example", true).unwrap();
        assert!(removed.list_changed);
        assert_eq!(removed.moved_to_spam, 0);
        assert_eq!(kind_of(&store, "a"), Some(FolderKind::Spam));
        assert!(store.sender_list.blocked().is_empty());
    }

    #[test]
    fn enforcement_sweep_is_idempotent_and_exempts() {
        let (mut store, ..) = store_with();
        store.sender_list.block("junk.example");
        store.sender_list.allow("friend@junk.example");
        store.sender_list.allow("good.example");
        let plan = enforcement_plan(&store);
        assert_eq!(plan.move_to_spam_ids.len(), 2);
        assert_eq!(plan.rescue_to_inbox_ids.len(), 1);
        assert_eq!(plan.exempt_ids.len(), 2);
        assert_eq!(apply_enforcement(&mut store), (2, 1, 2));
        assert_eq!(apply_enforcement(&mut store), (0, 0, 2));
        assert_eq!(kind_of(&store, "friend"), Some(FolderKind::Inbox));
        assert_eq!(kind_of(&store, "rescue"), Some(FolderKind::Inbox));
    }

    #[test]
    fn candidates_entries_and_refusals() {
        let (mut store, ..) = store_with();
        let candidates = block_candidates(&store, 10);
        assert_eq!(candidates[0].email, "spam@junk.example");
        assert_eq!(candidates[0].messages, 3, "inbox copies only");
        assert!(candidates
            .iter()
            .all(|c| c.email != store.accounts[0].email));
        let rescue = rescue_candidates(&store, 10);
        assert_eq!(rescue.len(), 2);
        store.sender_list.block("junk.example");
        // Blocked senders leave the candidate list.
        assert!(block_candidates(&store, 10)
            .iter()
            .all(|c| !c.email.ends_with("@junk.example")));
        let rows = sender_entries(&store);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].scope, "domain");
        assert_eq!(rows[0].matching, 7, "all folders, Sent copy included");
        assert_eq!(rows[0].inbox, 5);
        assert_eq!(rows[0].spam, 1);
        // Refusals name the problem.
        let own = store.accounts[0].email.clone();
        assert!(plan_sender_action(&store, SenderAction::Block, &own)
            .unwrap_err()
            .contains("your own account"));
        assert!(
            plan_sender_action(&store, SenderAction::Block, "not a sender")
                .unwrap_err()
                .contains("invalid sender entry")
        );
        assert!(SenderAction::parse("delete").is_err());
        assert_eq!(SenderAction::parse(" Allow ").unwrap(), SenderAction::Allow);
    }

    #[test]
    fn apply_rules_routes_new_mail_by_sender_list() {
        let (mut store, ..) = store_with();
        store.sender_list.block("junk.example");
        store.sender_list.allow("good.example");
        // Blocked Inbox mail goes to Spam; flagged stays.
        let log = crate::apply_rules(&mut store, "a");
        assert_eq!(log, ["sender list: blocked sender moved to Spam"]);
        assert_eq!(kind_of(&store, "a"), Some(FolderKind::Spam));
        assert!(crate::apply_rules(&mut store, "flagged").is_empty());
        assert_eq!(kind_of(&store, "flagged"), Some(FolderKind::Inbox));
        // Allowed Spam mail is rescued to the Inbox.
        let log = crate::apply_rules(&mut store, "rescue");
        assert_eq!(
            log,
            ["sender list: allowed sender rescued from Spam to Inbox"]
        );
        assert_eq!(kind_of(&store, "rescue"), Some(FolderKind::Inbox));
        // Sent mail is never routed, whatever the verdict.
        assert!(crate::apply_rules(&mut store, "sentcopy").is_empty());
        assert_eq!(kind_of(&store, "sentcopy"), Some(FolderKind::Sent));
    }

    #[test]
    fn sender_list_round_trips_through_store_json() {
        let (mut store, ..) = store_with();
        apply_sender_action(&mut store, SenderAction::Block, "junk.example", false).unwrap();
        apply_sender_action(&mut store, SenderAction::Allow, "pal@good.example", false).unwrap();
        let back = MailStore::from_json(&store.to_json()).unwrap();
        assert_eq!(back.sender_list.blocked(), ["junk.example"]);
        assert_eq!(back.sender_list.allowed(), ["pal@good.example"]);
        assert_eq!(
            back.sender_list.verdict("x@junk.example"),
            SenderVerdict::Blocked
        );
    }
}
