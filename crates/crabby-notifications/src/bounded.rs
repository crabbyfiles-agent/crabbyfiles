//! Bounded, redacted echoes of hostile strings.
//!
//! Most input surfaces in this crate already cap and
//! sanitise what they *store* or *display as content*
//! (notification posting, D-Bus Notify, persistence,
//! digest and schedules). The remaining leak shape is the *echo*: an
//! error message, audit detail, log line, CLI refusal or
//! explanation label that quotes an attacker-supplied
//! string back. Quoted whole, that string can be
//! megabytes long, carry control/bidi characters that
//! forge log lines or spoof direction, or be
//! credential-shaped and ride into logs and agent
//! responses that were never meant to hold secrets.
//!
//! This module is a thin sink wrapper only: the
//! credential judgement itself lives in the shared
//! `crabby-redact` home (the same engine login, lock,
//! services, firewall, recovery and diskmgr route
//! through), so a shape judged there is judged here and
//! the copies cannot drift. [`echo_bounded`] scans only
//! a bounded prefix, strips control/format characters,
//! then delegates to the shared redact-then-cap;
//! [`redact_secret_shaped`] delegates to the shared
//! uncapped redactor, whose own scan bound
//! (`crabby_redact::MAX_SCAN_CHARS`) is far wider than
//! any echo, so long benign text (a digest or audit detail)
//! survives whole instead of losing its tail to a
//! local cap. Content the user is meant to see (a notification
//! title or body they are meant to read) does not
//! go through here; this is for quoting untrusted text
//! *about* itself, where recognisability matters and
//! fidelity does not.

/// Default cap for a quoted hostile string in an error,
/// audit detail, or CLI refusal.
pub const MAX_ECHO_CHARS: usize = 128;

/// Bound `s` to `max_chars` characters, appending `…`
/// when anything was cut so truncation is visible, never
/// silent. Scans at most `max_chars + 1` chars.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars.saturating_add(1)).collect();
    if out.chars().count() <= max_chars {
        return out;
    }
    out = out.chars().take(max_chars).collect();
    out.push('\u{2026}');
    out
}

/// Quote `s` safely at `max_chars`: bounded scan, control
/// characters folded to spaces, format/bidi characters
/// stripped (shared format set), credential-shaped
/// values masked by the shared judgement, then capped
/// with a visible marker. The cap is applied at this
/// sink, by original offset inside the shared
/// redact-then-cap, so redaction shrinkage cannot pull
/// a beyond-cap fragment into the echo.
pub fn echo_bounded(s: &str, max_chars: usize) -> String {
    // Scan only enough prefix to fill the echo even after
    // stripping/redaction shrinks it; a megabyte of bidi
    // marks must not be walked whole to quote 128 chars.
    let scan_cap = max_chars.saturating_mul(4).saturating_add(256);
    let cleaned: String = s
        .chars()
        .take(scan_cap)
        .filter_map(|c| {
            if c.is_control() {
                Some(' ')
            } else if crabby_redact::supplement::supplement_is_format_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let truncated = s.chars().take(scan_cap.saturating_add(1)).count() > scan_cap;
    let mut out = crabby_redact::redact_capped(&cleaned, max_chars);
    if truncated && !out.is_empty() && !out.ends_with('\u{2026}') {
        out = truncate_chars(&format!("{out}\u{2026}"), max_chars.saturating_add(1));
    }
    out
}

/// Mask credential-shaped values in `text` with the
/// shared `crabby-redact` judgement: assignments,
/// headers, auth schemes (including digit-bearing
/// custom schemes and bare Basic), PEM blocks, URL
/// userinfo with or without a password colon,
/// credential-named query parameters, encoded/fullwidth
/// spellings, ordinary-separator and prefix-glued keys,
/// and bare provider tokens. No local cap: the shared
/// scan bound applies and marks truncation visibly, so
/// a long benign summary keeps its tail. Callers that
/// quote into a bounded sink cap with [`echo_bounded`]
/// or their own sink cap after this.
pub fn redact_secret_shaped(text: &str) -> String {
    crabby_redact::redact(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_marks_the_cut_on_a_char_boundary() {
        assert_eq!(truncate_chars("héllo", 5), "héllo");
        assert_eq!(truncate_chars("héllo wörld", 5), "héllo…");
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("x", 0), "…");
        assert_eq!(truncate_chars("abcd", 4), "abcd");
        assert_eq!(truncate_chars("héllo", usize::MAX), "héllo");
    }

    #[test]
    fn echo_strips_control_bidi_and_bounds_scan() {
        let hostile = format!("report\u{202e}\u{200b}\n\u{1b}[31m{}", "x".repeat(100_000));
        let echo = echo_bounded(&hostile, 32);
        assert!(echo.chars().count() <= 33, "{echo}");
        assert!(!echo.contains('\u{202e}') && !echo.contains('\u{200b}'));
        assert!(!echo.contains('\n') && !echo.contains('\u{1b}'));
        // A wall of stripped chars cannot hide the cap or
        // make the echo walk the whole input.
        let wall = "\u{202e}".repeat(1_000_000);
        assert_eq!(echo_bounded(&wall, 32), "");
        assert_eq!(echo_bounded("", 32), "");
        assert_eq!(echo_bounded("plain name", 32), "plain name");
    }

    #[test]
    fn shared_judgement_masks_credential_shapes() {
        for shape in [
            "app --token=abc123 --verbose",
            "app --api-key abc123 run",
            "env DB_PASSWORD=hunter2 app",
            "curl -H Authorization: Bearer xyz123 https://x.test",
            "Authorization: Custom123 hunter2",
            "basic dXNlcjpwYXNz",
            "-----BEGIN PRIVATE KEY----- abc123",
            "bindpw=abc123",
            "--bindpw abc123",
            "login=abc123",
            "username=abc123",
            "secretbanana=abc123",
            "tokenbanana=abc123",
            "passwordabc123",
            "bindpw-abc123",
            "token%3dabc123",
            "token%253dabc123",
            "token&equals;abc123",
            "password->abc123",
            "password|abc123",
            "password/abc123",
            "password#abc123",
            "password~abc123",
            "colleague+abc123",
            "https://menu-abc123@host/",
            "https://host/x?bindpw=abc123&page=2",
            "otp 483920 for sign-in",
            "git clone https://user:p@ss@host/repo.git",
            "curl -u ada:hunter2 https://x.test",
            "app ghp_1234567890abcdef run",
            "app AKIAIOSFODNN7EXAMPLE run",
            "curl -H Cookie: session=abc123 theme=dark https://x.test",
        ] {
            let out = redact_secret_shaped(shape);
            for secret in ["abc123", "hunter2", "xyz123", "483920", "dXNlcjpwYXNz"] {
                assert!(!out.contains(secret), "{shape} -> {out}");
            }
        }
    }

    #[test]
    fn joined_alpha_tail_and_value_neighbour_shapes() {
        // Alphabetic tail behind an ordinary-separator
        // join masks in both sinks, whatever glyph or
        // encoding spells the join.
        for shape in [
            "password#correcthorse",
            "password~correcthorse",
            "password-correcthorse",
            "password.correcthorse",
            "bindpw-correcthorse",
            "password%23correcthorse",
            "password&num;correcthorse",
            "bindpw\u{ff0d}correcthorse",
        ] {
            assert!(
                !redact_secret_shaped(shape).contains("correcthorse"),
                "{shape}"
            );
            assert!(
                !echo_bounded(shape, 128).contains("correcthorse"),
                "{shape}"
            );
        }
        for benign in ["password-rotation", "secret.txt", "api_menu", "login-page"] {
            assert_eq!(redact_secret_shaped(benign), benign, "{benign}");
            assert_eq!(echo_bounded(benign, 128), benign, "{benign}");
        }
        // A value ending in a credential keyword masks
        // whole and its list neighbour stands exact.
        for (shape, expected) in [
            ("bindpw=plainsecret&page=2", "bindpw=[redacted]&page=2"),
            ("login=plainsecret&page=2", "login=[redacted]&page=2"),
            (
                "username=plainpassword&page=2",
                "username=[redacted]&page=2",
            ),
            ("bindpw=mytoken;page=2", "bindpw=[redacted];page=2"),
            (
                "https://example.com/?bindpw=plainsecret&page=2",
                "https://example.com/?bindpw=[redacted]&page=2",
            ),
        ] {
            assert_eq!(redact_secret_shaped(shape), expected, "{shape}");
            assert_eq!(echo_bounded(shape, 128), expected, "{shape}");
        }
    }

    #[test]
    fn benign_neighbours_stand_exact() {
        for benign in [
            "monkey=banana",
            "author=ada",
            "tokenizer=fast",
            "secretary=ada",
            "password rotation",
            "report2024",
            "fish & chips",
            "fish+chips",
            "login page",
            "username field",
            "colleague meeting",
            "app --author=ada --output=/tmp/x",
            "app --compass=north ext=pdf size:large",
            "secret plans for the weekend",
            "",
        ] {
            assert_eq!(redact_secret_shaped(benign), benign, "{benign}");
        }
    }

    #[test]
    fn long_benign_text_keeps_its_tail() {
        // No local whole-input cap: a benign text well
        // past the old 4096-char bound survives whole,
        // tail included, with no truncation marker.
        let long = format!("{}tail-marker", "ordinary summary words ".repeat(400));
        assert!(long.chars().count() > 4_096);
        assert_eq!(redact_secret_shaped(&long), long);
        // Floods stay bounded at the echo sink and a
        // secret at the head is masked before the cap.
        let echo = echo_bounded(&format!("--token=abc123 {}", "y".repeat(100_000)), 64);
        assert!(echo.starts_with("--token=[redacted]"), "{echo}");
        assert!(echo.chars().count() <= 65, "{echo}");
        assert!(!echo.contains("abc123"));
    }

    #[test]
    fn agent_audit_masks_credential_shaped_action_id() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::model::{Center, NewNotification};
        let now = crate::now_unix();
        let mut center = Center::default();
        let outcome = center
            .post(
                NewNotification::new("mail", "Mail", "Hello", "body")
                    .action("--token=abc123", "Open"),
                now,
            )
            .unwrap();
        let id = outcome.id.unwrap();
        let perms = AgentPermissions {
            can_invoke_actions: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(center, perms);
        let _ = api.invoke_action(id, "--token=abc123", true, now);
        assert!(
            api.audit().iter().all(|a| !a.detail.contains("abc123")),
            "{:?}",
            api.audit().iter().map(|a| &a.detail).collect::<Vec<_>>()
        );
    }
}
