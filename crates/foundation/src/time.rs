//! Shared wall-clock helpers: one owner for the Unix-seconds
//! posture per-crate copies shared, so pre-epoch handling
//! cannot drift between them.

/// Current Unix time in whole seconds; 0 if the system clock
/// is before the epoch.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Current Unix time in whole seconds as u64; 0 if the
/// system clock is before the epoch.
pub fn now_unix_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Days in a Gregorian month; 0 for an invalid month.
pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{days_in_month, now_unix, now_unix_u64};

    #[test]
    fn now_unix_is_plausible_and_monotonic_enough() {
        let a = now_unix();
        // After 2020-01-01 and before 2100-01-01.
        assert!(a > 1_577_836_800 && a < 4_102_444_800);
        assert!(now_unix() >= a);
        assert_eq!(now_unix_u64() as i64, now_unix());
    }

    #[test]
    fn days_in_month_leap_and_invalid() {
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2026, 4), 30);
        assert_eq!(days_in_month(2026, 0), 0);
        assert_eq!(days_in_month(2026, 13), 0);
    }
}
