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

#[cfg(test)]
mod tests {
    use super::{now_unix, now_unix_u64};

    #[test]
    fn now_unix_is_plausible_and_monotonic_enough() {
        let a = now_unix();
        // After 2020-01-01 and before 2100-01-01.
        assert!(a > 1_577_836_800 && a < 4_102_444_800);
        assert!(now_unix() >= a);
        assert_eq!(now_unix_u64() as i64, now_unix());
    }
}
