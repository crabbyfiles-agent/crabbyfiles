//! Shared filesystem open helpers.
//!
//! One owner for the regular-file/no-follow open posture every
//! sidecar-book loader shares (Store, Office, and later
//! consumers), so the symlink/FIFO refusal cannot drift between
//! per-crate copies.

/// Open an existing file without following a final symlink and
/// without blocking on a FIFO/device swapped in after a loader's
/// metadata check. The regular-file check is on the opened
/// handle, so the inode checked is the inode read; loaders keep
/// their own `take(cap + 1)` bound and error vocabulary.
///
/// Hard links are deliberately *not* refused here (chief 0641
/// posture decision): a crash between the hard-link and
/// temp-unlink in an atomic no-replace write legitimately leaves
/// a recovery journal at link count 2, and refusing it would
/// block the recovery it exists for; user-named
/// artifacts/manifests may likewise be hardlinked from a
/// content-addressed cache and are trusted only after size +
/// SHA-256 / signature verification, never by path. Places
/// where a hard link is an escape from a contained tree refuse
/// it at that call site instead.
pub fn open_regular_nofollow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a regular non-symlink file; refusing",
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        options.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK (BSD)
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        options.custom_flags(0o400_000 | 0o4_000); // O_NOFOLLOW | O_NONBLOCK (Linux)
    }
    let file = options.open(path)?;
    match file.metadata() {
        Ok(meta) if meta.is_file() => Ok(file),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file (FIFO/device/directory refused)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::open_regular_nofollow;
    use std::io::Read;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-foundation-fs-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn regular_file_opens_and_reads() {
        let dir = scratch("regular");
        let path = dir.join("book.bin");
        std::fs::write(&path, b"sidecar").unwrap();
        let mut file = open_regular_nofollow(&path).unwrap();
        let mut buf = String::new();
        file.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "sidecar");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_and_missing_are_refused() {
        let dir = scratch("dir");
        assert!(open_regular_nofollow(&dir).is_err());
        assert!(open_regular_nofollow(&dir.join("absent")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_refused() {
        let dir = scratch("symlink");
        let target = dir.join("target.bin");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_regular_nofollow(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
