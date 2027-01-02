//! Saved searches (smart folders): named, persisted search
//! queries that stay live as notes change.
//!
//! A saved search is only a name plus a query in the ordinary
//! search language (`search::parse_query`: terms, `#tag`,
//! `"phrases"`, `-exclusions`, field filters). Opening one runs
//! that query against the current library, so membership is
//! always current — nothing is copied or filed, and deleting a
//! saved search never touches a note. This is the organization
//! surface mainstream notes apps expose as smart folders /
//! saved searches; before this module the query had to be
//! retyped every time (the search box is session-only and the
//! prefs sidecar deliberately never persists it).
//!
//! Rules, shared by the GUI, the agent facade and the store
//! loader so no path can create a record another path refuses:
//! - names are trimmed, control-free, at most
//!   [`MAX_SAVED_SEARCH_NAME_BYTES`] bytes, and unique
//!   case-insensitively (two sidebar rows that differ only by
//!   case would be indistinguishable);
//! - queries are trimmed, control-free, at most
//!   `search::MAX_QUERY_BYTES` bytes, and must parse to at
//!   least one clause (a query of only `-` or `""` would
//!   silently match nothing/everything depending on the path);
//! - at most [`MAX_SAVED_SEARCHES`] per library, kept in
//!   user-controlled display order (move up/down);
//! - timestamps are Unix seconds supplied by the caller, like
//!   the rest of the model, and must be in the sane range the
//!   loader accepts so a created record always reloads.

use std::fmt;

use crate::model::{valid_reminder_at, Id, Store};
use crate::search::{parse_query, SearchIndex, MAX_QUERY_BYTES};

/// Library cap: generous for a sidebar, small enough that the
/// sidebar/panel counts (one index search per row) stay cheap.
pub const MAX_SAVED_SEARCHES: usize = 200;
/// Name cap in bytes (a sidebar label, not a document).
pub const MAX_SAVED_SEARCH_NAME_BYTES: usize = 512;
/// Query cap in bytes: exactly what the search parser honours,
/// so a saved query is never silently truncated at run time.
pub const MAX_SAVED_SEARCH_QUERY_BYTES: usize = MAX_QUERY_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearch {
    pub id: Id,
    pub name: String,
    pub query: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Why a saved-search change was refused. Carries no unbounded
/// user text: the duplicate-name payload is an existing stored
/// name, already capped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedSearchError {
    EmptyName,
    NameTooLong,
    NameHasControls,
    EmptyQuery,
    QueryTooLong,
    QueryHasControls,
    /// Parses to no clause (`-`, `""`, whitespace only).
    QueryHasNoClauses,
    DuplicateName(String),
    TooMany,
    NotFound,
    BadTimestamp,
    /// Restore-only: the record is not in canonical stored
    /// form (padded name/query), so the loader would refuse it.
    NonCanonical,
    /// Restore-only: the id is zero, out of range, at/past
    /// `next_id`, or already used by another record (note,
    /// notebook, revision, attachment or saved search).
    IdInUse,
}

impl fmt::Display for SavedSearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SavedSearchError::EmptyName => write!(f, "saved search name is empty"),
            SavedSearchError::NameTooLong => write!(
                f,
                "saved search name exceeds {MAX_SAVED_SEARCH_NAME_BYTES} bytes"
            ),
            SavedSearchError::NameHasControls => {
                write!(f, "saved search name contains control characters")
            }
            SavedSearchError::EmptyQuery => write!(f, "saved search query is empty"),
            SavedSearchError::QueryTooLong => write!(
                f,
                "saved search query exceeds {MAX_SAVED_SEARCH_QUERY_BYTES} bytes"
            ),
            SavedSearchError::QueryHasControls => {
                write!(f, "saved search query contains control characters")
            }
            SavedSearchError::QueryHasNoClauses => {
                write!(f, "saved search query has no search clauses")
            }
            SavedSearchError::DuplicateName(name) => {
                write!(f, "a saved search named {name:?} already exists")
            }
            SavedSearchError::TooMany => {
                write!(f, "library already has {MAX_SAVED_SEARCHES} saved searches")
            }
            SavedSearchError::NotFound => write!(f, "no such saved search"),
            SavedSearchError::BadTimestamp => {
                write!(f, "saved search timestamp out of range")
            }
            SavedSearchError::NonCanonical => {
                write!(f, "saved search record is not in canonical form")
            }
            SavedSearchError::IdInUse => {
                write!(f, "saved search id is already in use or out of range")
            }
        }
    }
}
impl std::error::Error for SavedSearchError {}

type Result<T> = std::result::Result<T, SavedSearchError>;

/// Canonical name form, or the reason it cannot be stored.
/// The loader requires the stored form to equal this, so a
/// hand-edited store with padded/control names is corrupt,
/// not silently rewritten.
pub fn validate_saved_search_name(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(SavedSearchError::NameHasControls);
    }
    let name = raw.trim();
    if name.is_empty() {
        return Err(SavedSearchError::EmptyName);
    }
    if name.len() > MAX_SAVED_SEARCH_NAME_BYTES {
        return Err(SavedSearchError::NameTooLong);
    }
    Ok(name.to_string())
}

/// Canonical query form, or the reason it cannot be stored.
pub fn validate_saved_search_query(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(SavedSearchError::QueryHasControls);
    }
    let query = raw.trim();
    if query.is_empty() {
        return Err(SavedSearchError::EmptyQuery);
    }
    if query.len() > MAX_SAVED_SEARCH_QUERY_BYTES {
        return Err(SavedSearchError::QueryTooLong);
    }
    if parse_query(query).is_empty() {
        return Err(SavedSearchError::QueryHasNoClauses);
    }
    Ok(query.to_string())
}

/// Uniqueness key: Unicode lowercase of the trimmed name.
pub fn saved_search_name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn check_timestamp(now: i64) -> Result<()> {
    if valid_reminder_at(now) {
        Ok(())
    } else {
        Err(SavedSearchError::BadTimestamp)
    }
}

/// One saved search carried by an export file (markdown
/// sidecar or ENEX extension note), before it is restored
/// into a store. Ids deliberately do not travel: they are
/// device-local, so a restored search is allocated a fresh
/// id in the destination library. Timestamps travel when
/// the export carries them; `None` means the import time is
/// used, as with imported notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedSavedSearch {
    pub name: String,
    pub query: String,
    pub created_at: Option<i64>,
    pub updated_at: Option<i64>,
}

/// What restoring exported saved searches did: the fresh ids
/// allocated, in export (display) order, and the names that
/// were skipped because the destination library already has
/// a saved search with that name (case-insensitive). A skip
/// never overwrites the existing query; callers report the
/// skipped names so a differing query is a named loss, not a
/// silent one. Re-importing the same export is therefore
/// idempotent for saved searches, unlike notes, which
/// duplicate by design.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedSearchImportOutcome {
    pub imported_ids: Vec<Id>,
    pub skipped_existing: Vec<String>,
}

impl Store {
    pub fn saved_search(&self, id: Id) -> Option<&SavedSearch> {
        self.saved_searches.iter().find(|s| s.id == id)
    }

    /// The saved search with this name (case-insensitive), if any.
    pub fn saved_search_by_name(&self, name: &str) -> Option<&SavedSearch> {
        let key = saved_search_name_key(name);
        self.saved_searches
            .iter()
            .find(|s| saved_search_name_key(&s.name) == key)
    }

    fn check_name_free(&self, name: &str, except: Option<Id>) -> Result<()> {
        let key = saved_search_name_key(name);
        if let Some(existing) = self
            .saved_searches
            .iter()
            .find(|s| Some(s.id) != except && saved_search_name_key(&s.name) == key)
        {
            return Err(SavedSearchError::DuplicateName(existing.name.clone()));
        }
        Ok(())
    }

    /// Judge exported saved searches against every rule the
    /// store loader applies, without changing the store:
    /// canonical (trimmed) names/queries, clause-bearing
    /// bounded queries, no duplicate names within the export
    /// itself (case-insensitive), sane non-reversed
    /// timestamps, and the [`MAX_SAVED_SEARCHES`] cap
    /// counting only records that would actually be added
    /// (names the library already has are skipped on import,
    /// so they do not consume cap). Returns the canonical
    /// records in export order. Importers run this as a
    /// preflight so a corrupt export refuses the whole
    /// import before any note or file is touched, matching
    /// the store loader's corrupt-record refusal.
    pub fn validate_imported_saved_searches(
        &self,
        records: &[ImportedSavedSearch],
    ) -> Result<Vec<ImportedSavedSearch>> {
        if records.len() > MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::TooMany);
        }
        let mut canonical = Vec::with_capacity(records.len());
        let mut seen_keys: Vec<String> = Vec::with_capacity(records.len());
        let mut additions = 0usize;
        for record in records {
            let name = validate_saved_search_name(&record.name)?;
            let query = validate_saved_search_query(&record.query)?;
            for at in [record.created_at, record.updated_at].into_iter().flatten() {
                check_timestamp(at)?;
            }
            if let (Some(created), Some(updated)) = (record.created_at, record.updated_at) {
                if updated < created {
                    return Err(SavedSearchError::BadTimestamp);
                }
            }
            let key = saved_search_name_key(&name);
            if seen_keys.contains(&key) {
                return Err(SavedSearchError::DuplicateName(name));
            }
            seen_keys.push(key);
            if self.saved_search_by_name(&name).is_none() {
                additions += 1;
            }
            canonical.push(ImportedSavedSearch {
                name,
                query,
                created_at: record.created_at,
                updated_at: record.updated_at,
            });
        }
        if self.saved_searches.len() + additions > MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::TooMany);
        }
        Ok(canonical)
    }

    /// Restore exported saved searches at the end of the
    /// display order, in export order. Atomic: the whole
    /// batch is validated first (see
    /// [`Store::validate_imported_saved_searches`]), so a
    /// corrupt, duplicate, clauseless or over-cap batch
    /// inserts nothing. A name the library already has is
    /// skipped and reported, never overwritten. This only
    /// carries name/query/timestamps — it never runs a query
    /// or counts matches, so importing cannot become a body
    /// oracle; running/counting stays behind the body grant
    /// exactly as for searches created in the app.
    pub fn import_saved_searches(
        &mut self,
        records: &[ImportedSavedSearch],
        now: i64,
    ) -> Result<SavedSearchImportOutcome> {
        let canonical = self.validate_imported_saved_searches(records)?;
        if canonical
            .iter()
            .any(|r| r.created_at.is_none() && r.updated_at.is_none())
        {
            check_timestamp(now)?;
        }
        let mut outcome = SavedSearchImportOutcome::default();
        for record in canonical {
            if self.saved_search_by_name(&record.name).is_some() {
                outcome.skipped_existing.push(record.name);
                continue;
            }
            let created_at = record.created_at.or(record.updated_at).unwrap_or(now);
            let updated_at = record.updated_at.unwrap_or(created_at).max(created_at);
            let id = self.alloc_id();
            self.saved_searches.push(SavedSearch {
                id,
                name: record.name,
                query: record.query,
                created_at,
                updated_at,
            });
            outcome.imported_ids.push(id);
        }
        Ok(outcome)
    }

    /// Create a saved search at the end of the display order.
    pub fn create_saved_search(&mut self, name: &str, query: &str, now: i64) -> Result<Id> {
        let name = validate_saved_search_name(name)?;
        let query = validate_saved_search_query(query)?;
        check_timestamp(now)?;
        if self.saved_searches.len() >= MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::TooMany);
        }
        self.check_name_free(&name, None)?;
        let id = self.alloc_id();
        self.saved_searches.push(SavedSearch {
            id,
            name,
            query,
            created_at: now,
            updated_at: now,
        });
        Ok(id)
    }

    pub fn rename_saved_search(&mut self, id: Id, name: &str, now: i64) -> Result<()> {
        let name = validate_saved_search_name(name)?;
        check_timestamp(now)?;
        if self.saved_search(id).is_none() {
            return Err(SavedSearchError::NotFound);
        }
        self.check_name_free(&name, Some(id))?;
        let saved = self
            .saved_searches
            .iter_mut()
            .find(|s| s.id == id)
            .expect("checked above");
        saved.name = name;
        saved.updated_at = now.max(saved.created_at);
        Ok(())
    }

    /// Point an existing saved search at a new query (the
    /// "update to current search" flow), keeping name/order.
    pub fn update_saved_search_query(&mut self, id: Id, query: &str, now: i64) -> Result<()> {
        let query = validate_saved_search_query(query)?;
        check_timestamp(now)?;
        let saved = self
            .saved_searches
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(SavedSearchError::NotFound)?;
        saved.query = query;
        saved.updated_at = now.max(saved.created_at);
        Ok(())
    }

    /// Delete a saved search. Notes are never touched.
    pub fn delete_saved_search(&mut self, id: Id) -> bool {
        let before = self.saved_searches.len();
        self.saved_searches.retain(|s| s.id != id);
        self.saved_searches.len() != before
    }

    /// Restore a previously deleted saved search exactly
    /// (same id, name, query, timestamps and display
    /// position) — the undo path. The record is caller
    /// supplied (an undo token can be forged or stale), so
    /// it is judged by every rule the loader and save-side
    /// validation apply, plus id uniqueness across the whole
    /// shared id space: inserting anything less would wedge
    /// later saves or collide with a live record.
    pub fn restore_saved_search(&mut self, record: SavedSearch, index: usize) -> Result<()> {
        if self.saved_searches.len() >= MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::TooMany);
        }
        if validate_saved_search_name(&record.name)? != record.name
            || validate_saved_search_query(&record.query)? != record.query
        {
            return Err(SavedSearchError::NonCanonical);
        }
        if !valid_reminder_at(record.created_at)
            || !valid_reminder_at(record.updated_at)
            || record.updated_at < record.created_at
        {
            return Err(SavedSearchError::BadTimestamp);
        }
        if record.id == 0 || record.id > u64::MAX - 1_000_000 || record.id >= self.next_id {
            return Err(SavedSearchError::IdInUse);
        }
        let id_taken = self.saved_searches.iter().any(|s| s.id == record.id)
            || self.notebooks.iter().any(|n| n.id == record.id)
            || self
                .notes
                .iter()
                .any(|n| n.id == record.id || n.attachments.iter().any(|a| a.id == record.id))
            || self
                .revisions
                .iter()
                .any(|r| r.id == record.id || r.attachments.iter().any(|a| a.id == record.id));
        if id_taken {
            return Err(SavedSearchError::IdInUse);
        }
        self.check_name_free(&record.name, None)?;
        let at = index.min(self.saved_searches.len());
        self.saved_searches.insert(at, record);
        Ok(())
    }

    /// Copy a saved search under a fresh unique name
    /// (`Name copy`, `Name copy 2`, ...), right after the
    /// original in display order.
    pub fn duplicate_saved_search(&mut self, id: Id, now: i64) -> Result<Id> {
        check_timestamp(now)?;
        let pos = self
            .saved_searches
            .iter()
            .position(|s| s.id == id)
            .ok_or(SavedSearchError::NotFound)?;
        if self.saved_searches.len() >= MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::TooMany);
        }
        let original = self.saved_searches[pos].clone();
        let name = self.unique_saved_search_name(&format!("{} copy", original.name));
        let new_id = self.alloc_id();
        self.saved_searches.insert(
            pos + 1,
            SavedSearch {
                id: new_id,
                name,
                query: original.query,
                created_at: now,
                updated_at: now,
            },
        );
        Ok(new_id)
    }

    /// Move one step in display order (`delta` -1/+1; other
    /// values clamp to one step). False at either end / unknown.
    pub fn move_saved_search(&mut self, id: Id, delta: i32) -> bool {
        let Some(pos) = self.saved_searches.iter().position(|s| s.id == id) else {
            return false;
        };
        let target = if delta < 0 {
            pos.checked_sub(1)
        } else if delta > 0 {
            (pos + 1 < self.saved_searches.len()).then_some(pos + 1)
        } else {
            None
        };
        match target {
            Some(target) => {
                self.saved_searches.swap(pos, target);
                true
            }
            None => false,
        }
    }

    /// `base`, or `base 2`, `base 3`, ... — the first form not
    /// already taken (case-insensitively), truncated on a char
    /// boundary so the result always fits the name cap.
    pub fn unique_saved_search_name(&self, base: &str) -> String {
        let base = base.trim();
        let base = if base.is_empty() {
            "Saved search"
        } else {
            base
        };
        for n in 1..=MAX_SAVED_SEARCHES + 1 {
            let suffix = if n == 1 {
                String::new()
            } else {
                format!(" {n}")
            };
            let budget = MAX_SAVED_SEARCH_NAME_BYTES.saturating_sub(suffix.len());
            let mut head = base;
            if head.len() > budget {
                let mut end = budget;
                while end > 0 && !head.is_char_boundary(end) {
                    end -= 1;
                }
                head = head[..end].trim_end();
            }
            let candidate = format!("{head}{suffix}");
            if self.saved_search_by_name(&candidate).is_none() {
                return candidate;
            }
        }
        // Unreachable while the library cap holds (at most
        // MAX_SAVED_SEARCHES names can collide), but never loop.
        "Saved search".to_string()
    }
}

/// A human starting name for a query, for the save flow's
/// pre-filled name field: `#tag` filters and terms read back
/// as typed, common field filters get plain words, exclusions
/// are dropped (they narrow, they do not name). Bounded to a
/// sidebar-friendly length on a char boundary.
pub fn suggested_saved_search_name(query: &str) -> String {
    let parsed = parse_query(query);
    let mut parts: Vec<String> = Vec::new();
    for tag in &parsed.tag_filters {
        parts.push(format!("#{tag}"));
    }
    for phrase in &parsed.phrases {
        parts.push(format!("\"{}\"", phrase.join(" ")));
    }
    for term in &parsed.terms {
        parts.push(term.clone());
    }
    for filter in &parsed.field_filters {
        use crate::search::FieldFilter as F;
        let label = match filter {
            F::Pinned => Some("Pinned"),
            F::Archived => Some("Archived"),
            F::Unfiled => Some("Unfiled"),
            F::HasAttachment => Some("With attachments"),
            F::HasImage => Some("With images"),
            F::HasChecklist => Some("With checklists"),
            F::HasIncompleteChecklist => Some("Open checklists"),
            F::HasLink => Some("With links"),
            F::HasReminder => Some("With reminders"),
            F::ReminderDone => Some("Reminders done"),
            F::ReminderRepeating => Some("Repeating reminders"),
            F::Notebook(name) => {
                parts.push(name.replace('-', " "));
                None
            }
            F::DueBefore(_)
            | F::DueAfter(_)
            | F::Before(_)
            | F::After(_)
            | F::CreatedBefore(_)
            | F::CreatedAfter(_)
            | F::Words(_) => None,
        };
        if let Some(label) = label {
            parts.push(label.to_string());
        }
    }
    let joined = parts.join(" ");
    let joined = joined.trim();
    if joined.is_empty() {
        return "Saved search".to_string();
    }
    // Capitalise the first letter for a label feel, unless it
    // starts with `#`/`"` where the typed form reads better.
    let mut chars = joined.chars();
    let name = match chars.next() {
        Some(first) if first.is_alphabetic() => {
            first.to_uppercase().collect::<String>() + chars.as_str()
        }
        _ => joined.to_string(),
    };
    if name.len() <= 64 {
        return name;
    }
    let mut end = 64;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", name[..end].trim_end())
}

/// Live match count for a saved search against an index the
/// caller already maintains (sidebar/panel rows). Trashed
/// notes are never indexed, so they never count; archived
/// matches do, matching ordinary search.
pub fn saved_search_match_count(index: &SearchIndex, saved: &SavedSearch) -> usize {
    // Count-only, cached in the index until it changes: the
    // sidebar/panel ask every frame, so this must never run
    // a full scored/snippet search per row.
    index.count(&saved.query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn create_rename_update_move_duplicate_delete() {
        let mut store = demo_store(NOW);
        let a = store
            .create_saved_search("Release work", "#release is:pinned", NOW)
            .unwrap();
        let b = store
            .create_saved_search("Checklist queue", "has:incomplete-checklist", NOW)
            .unwrap();
        assert_eq!(store.saved_searches.len(), 4, "2 demo + 2 created");
        assert_eq!(store.saved_search(a).unwrap().created_at, NOW);

        // Case-insensitive duplicate names are refused.
        assert_eq!(
            store.create_saved_search("release WORK", "x", NOW),
            Err(SavedSearchError::DuplicateName("Release work".into()))
        );
        // Rename onto another saved search is refused; onto
        // itself (case change) is fine.
        assert!(matches!(
            store.rename_saved_search(b, "Release work", NOW),
            Err(SavedSearchError::DuplicateName(_))
        ));
        store
            .rename_saved_search(a, "RELEASE work", NOW + 10)
            .unwrap();
        assert_eq!(store.saved_search(a).unwrap().updated_at, NOW + 10);

        store
            .update_saved_search_query(a, "markdown -draft", NOW + 20)
            .unwrap();
        assert_eq!(store.saved_search(a).unwrap().query, "markdown -draft");

        // Order: move b up, then a is second; ends refuse.
        assert!(store.move_saved_search(b, -1));
        assert_eq!(store.saved_searches[2].id, b);
        assert!(store.move_saved_search(b, -1));
        assert!(store.move_saved_search(b, 1));
        assert!(!store.move_saved_search(a, 1));
        assert!(!store.move_saved_search(999_999, 1));

        let copy = store.duplicate_saved_search(a, NOW + 30).unwrap();
        assert_eq!(store.saved_search(copy).unwrap().name, "RELEASE work copy");
        // Copy lands right after the original.
        let pos = store.saved_searches.iter().position(|s| s.id == a).unwrap();
        assert_eq!(store.saved_searches[pos + 1].id, copy);
        let copy2 = store.duplicate_saved_search(a, NOW + 31).unwrap();
        assert_eq!(
            store.saved_search(copy2).unwrap().name,
            "RELEASE work copy 2"
        );

        assert!(store.delete_saved_search(copy));
        assert!(!store.delete_saved_search(copy));
        assert_eq!(store.saved_searches.len(), 5);
    }

    #[test]
    fn validation_bounds_hostile_input() {
        let mut store = Store::new();
        assert_eq!(
            store.create_saved_search("  ", "x", NOW),
            Err(SavedSearchError::EmptyName)
        );
        assert_eq!(
            store.create_saved_search("a\tb", "x", NOW),
            Err(SavedSearchError::NameHasControls)
        );
        assert_eq!(
            store.create_saved_search(&"n".repeat(513), "x", NOW),
            Err(SavedSearchError::NameTooLong)
        );
        assert_eq!(
            store.create_saved_search("ok", "   ", NOW),
            Err(SavedSearchError::EmptyQuery)
        );
        assert_eq!(
            store.create_saved_search("ok", "-", NOW),
            Err(SavedSearchError::QueryHasNoClauses)
        );
        assert_eq!(
            store.create_saved_search("ok", "\"\"", NOW),
            Err(SavedSearchError::QueryHasNoClauses)
        );
        assert_eq!(
            store.create_saved_search("ok", "a\nb", NOW),
            Err(SavedSearchError::QueryHasControls)
        );
        assert_eq!(
            store.create_saved_search("ok", &"x ".repeat(5000), NOW),
            Err(SavedSearchError::QueryTooLong)
        );
        assert_eq!(
            store.create_saved_search("ok", "x", -1),
            Err(SavedSearchError::BadTimestamp)
        );
        assert!(store.saved_searches.is_empty());
        // Cap: fill to the limit, one more refuses.
        for i in 0..MAX_SAVED_SEARCHES {
            store
                .create_saved_search(&format!("s{i}"), "x", NOW)
                .unwrap();
        }
        assert_eq!(
            store.create_saved_search("one more", "x", NOW),
            Err(SavedSearchError::TooMany)
        );
    }

    #[test]
    fn suggested_names_read_back_the_query() {
        assert_eq!(suggested_saved_search_name("#release"), "#release");
        assert_eq!(
            suggested_saved_search_name("is:pinned has:attachment"),
            "Pinned With attachments"
        );
        assert_eq!(suggested_saved_search_name("markdown -draft"), "Markdown");
        assert_eq!(suggested_saved_search_name("notebook:my-work"), "My work");
        assert_eq!(suggested_saved_search_name("-"), "Saved search");
        let long = suggested_saved_search_name(&"word ".repeat(40));
        assert!(long.len() <= 67 && long.ends_with("..."));
    }

    #[test]
    fn restore_saved_search_refuses_hostile_records() {
        let mut store = demo_store(NOW);
        let note_id = store.notes[0].id;
        let notebook_id = store.notebooks[0].id;
        // A genuine deleted record: allocated id, now free.
        let freed = store.create_saved_search("Restored", "#demo", NOW).unwrap();
        let good = store.saved_search(freed).unwrap().clone();
        assert!(store.delete_saved_search(freed));
        // A genuine deleted record restores at its position.
        store.restore_saved_search(good.clone(), 0).unwrap();
        assert_eq!(store.saved_searches[0].id, good.id);
        assert!(store.delete_saved_search(good.id));

        let hostile = [
            // Control / empty / over-cap / padded name.
            SavedSearch {
                name: "a\tb".into(),
                ..good.clone()
            },
            SavedSearch {
                name: "  ".into(),
                ..good.clone()
            },
            SavedSearch {
                name: "n".repeat(513),
                ..good.clone()
            },
            SavedSearch {
                name: " Padded ".into(),
                ..good.clone()
            },
            // Empty / clauseless / over-cap / control query.
            SavedSearch {
                query: "  ".into(),
                ..good.clone()
            },
            SavedSearch {
                query: "-".into(),
                ..good.clone()
            },
            SavedSearch {
                query: "x ".repeat(5000),
                ..good.clone()
            },
            SavedSearch {
                query: "a\nb".into(),
                ..good.clone()
            },
            // Reversed / out-of-range timestamps.
            SavedSearch {
                created_at: NOW + 1,
                ..good.clone()
            },
            SavedSearch {
                created_at: -1,
                updated_at: -1,
                ..good.clone()
            },
            // Id collisions across the shared id space, and
            // ids the allocator has not issued yet.
            SavedSearch {
                id: note_id,
                ..good.clone()
            },
            SavedSearch {
                id: notebook_id,
                ..good.clone()
            },
            SavedSearch {
                id: store.saved_searches[0].id,
                ..good.clone()
            },
            SavedSearch {
                id: 0,
                ..good.clone()
            },
            SavedSearch {
                id: store.next_id,
                ..good.clone()
            },
            SavedSearch {
                id: store.next_id + 100,
                ..good.clone()
            },
            // Duplicate name (case-insensitive).
            SavedSearch {
                name: store.saved_searches[0].name.to_uppercase(),
                ..good.clone()
            },
        ];
        for record in hostile {
            let before = store.saved_searches.len();
            assert!(
                store.restore_saved_search(record, 0).is_err(),
                "hostile restore must refuse"
            );
            assert_eq!(store.saved_searches.len(), before, "nothing inserted");
        }
        // Cap-full library refuses even a valid record.
        let mut full = Store::new();
        let freed = full.create_saved_search("Freed", "x", NOW).unwrap();
        assert!(full.delete_saved_search(freed));
        for i in 0..MAX_SAVED_SEARCHES {
            full.create_saved_search(&format!("s{i}"), "x", NOW)
                .unwrap();
        }
        let extra = SavedSearch {
            id: freed,
            name: "One more".into(),
            query: "x".into(),
            created_at: NOW,
            updated_at: NOW,
        };
        assert_eq!(
            full.restore_saved_search(extra, 0),
            Err(SavedSearchError::TooMany)
        );
    }

    #[test]
    fn import_saved_searches_is_atomic_and_skips_existing_names() {
        fn record(name: &str, query: &str) -> ImportedSavedSearch {
            ImportedSavedSearch {
                name: name.into(),
                query: query.into(),
                created_at: Some(1_000),
                updated_at: Some(1_100),
            }
        }
        let mut store = Store::new();
        store.create_saved_search("Existing", "#old", NOW).unwrap();
        // Existing name skipped (query kept), new ones land
        // in export order with their timestamps.
        let outcome = store
            .import_saved_searches(
                &[
                    record("existing", "#new"),
                    record("  Padded name  ", "  #work  "),
                    ImportedSavedSearch {
                        name: "No timestamps".into(),
                        query: "x".into(),
                        created_at: None,
                        updated_at: None,
                    },
                ],
                NOW,
            )
            .unwrap();
        assert_eq!(outcome.imported_ids.len(), 2);
        assert_eq!(outcome.skipped_existing, vec!["existing".to_string()]);
        assert_eq!(
            store.saved_search_by_name("Existing").unwrap().query,
            "#old"
        );
        assert_eq!(store.saved_searches[1].name, "Padded name");
        assert_eq!(store.saved_searches[1].query, "#work");
        assert_eq!(
            (
                store.saved_searches[1].created_at,
                store.saved_searches[1].updated_at
            ),
            (1_000, 1_100)
        );
        assert_eq!(store.saved_searches[2].created_at, NOW);

        // Corrupt batches insert nothing: duplicate within
        // the batch, clauseless query, reversed timestamps.
        for batch in [
            vec![record("Dup", "#a"), record("dup", "#b")],
            vec![record("Fine", "#a"), record("Empty", "-")],
            vec![ImportedSavedSearch {
                created_at: Some(2_000),
                updated_at: Some(1_000),
                ..record("Backwards", "#a")
            }],
        ] {
            let before = store.saved_searches.len();
            assert!(store.import_saved_searches(&batch, NOW).is_err());
            assert_eq!(
                store.saved_searches.len(),
                before,
                "atomic: nothing inserted"
            );
        }
        // Cap counts additions only: a full library can still
        // re-import its own searches (all skipped), but one
        // genuinely new name refuses the batch.
        let mut full = Store::new();
        for i in 0..MAX_SAVED_SEARCHES {
            full.create_saved_search(&format!("s{i}"), "x", NOW)
                .unwrap();
        }
        let outcome = full
            .import_saved_searches(&[record("S0", "y")], NOW)
            .unwrap();
        assert!(outcome.imported_ids.is_empty());
        assert_eq!(outcome.skipped_existing.len(), 1);
        assert_eq!(
            full.import_saved_searches(&[record("One more", "y")], NOW),
            Err(SavedSearchError::TooMany)
        );
    }

    #[test]
    fn match_count_is_live_and_excludes_trash() {
        let mut store = demo_store(NOW);
        let id = store.create_saved_search("Demo", "#demo", NOW).unwrap();
        let index = SearchIndex::build(&store);
        let saved = store.saved_search(id).unwrap().clone();
        let before = saved_search_match_count(&index, &saved);
        assert!(before >= 3);
        // Trash one matching note: the count follows without
        // touching the saved search.
        let victim = index.search("#demo")[0].note_id;
        store.trash(victim, NOW);
        let index = SearchIndex::build(&store);
        assert_eq!(saved_search_match_count(&index, &saved), before - 1);
        // Archived matches still count (ordinary search
        // includes them); only trash is excluded.
        let mut store = demo_store(NOW);
        let id = store.create_saved_search("Demo", "#demo", NOW).unwrap();
        let saved = store.saved_search(id).unwrap().clone();
        let index = SearchIndex::build(&store);
        let before = saved_search_match_count(&index, &saved);
        let victim = index.search("#demo")[0].note_id;
        store.set_archived(victim, true, NOW);
        let index = SearchIndex::build(&store);
        assert_eq!(saved_search_match_count(&index, &saved), before);
        assert_eq!(before, index.search("#demo").len());
    }
}
