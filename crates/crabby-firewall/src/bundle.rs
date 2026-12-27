//! Whole-vertical bundle completion: i18n, preferences + audit
//! persistence, firewall log parsing, accessibility semantics, and
//! read-only agent health/analysis/export helpers.
//!
//! Honesty: nothing here enforces anything. Log parsing only reads
//! text the caller supplies (or a file the caller names); persistence
//! only writes Crabby's own prefs/audit files; analysis is pure.

use crate::{Action, AuditEntry, Direction, Profile, Rule, Snapshot};
#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
use std::io::Read;
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
use std::io::Write;
use std::path::{Path, PathBuf};

// ------------------------------------------------------------------ file IO
//
// Plan/file TOCTOU: a file validated by path and then used by path
// can be swapped in between (regular file -> symlink/FIFO/hardlink,
// parent component -> symlink), so the bytes read or the entry
// replaced are not the ones that were checked. On
// Linux/Android/macOS every operation below is fd-relative (the
// house pattern from crabby-lock prefs / core contained
// extraction): parent components are walked from `/` (or `.`)
// relative to a pinned parent fd with O_NOFOLLOW|O_DIRECTORY, the
// final file is opened with openat(O_NOFOLLOW|O_NONBLOCK), reads
// re-verify fstat identity after the read, and writes create the
// temp file and renameat inside the pinned directory after
// re-verifying the destination identity (and, for the audit log,
// its exact validated contents) immediately before the rename.
// A symlinked parent component is refused (macOS canonical
// /tmp|/var|/etc -> /private/* prefixes excepted), as are a
// symlinked/non-regular/hardlinked destination. Residual honest
// limit: a swap in the instant between the final recheck and
// renameat can still replace the directory entry being renamed
// over; rename never writes through a symlink or hardlink target,
// so the worst case is forking/clobbering that swapped-in entry,
// never mutating the file it points at. Other platforms keep a
// path-based fallback with the same symlink checks/rechecks
// (and, on Unix, the same mode/owner trust checks); the
// component-swap window there remains (no dirfd rename in std),
// and Windows has no ACL owner/mode check in std, so parent
// trust there is unchecked beyond reparse refusal.
// openat/mkdirat/renameat/unlinkat are libc (OS API) declarations;
// no new dependency.

/// 128-bit OS-CSPRNG nonce (foundation: /dev/urandom,
/// BCryptGenRandom on Windows) for import ids and temp names.
/// Time+pid was predictable and collides across pid namespaces;
/// the time/pid/counter mix below is a uniqueness-only fallback
/// for when the OS RNG is unavailable, never the primary source.
pub(crate) fn os_random_u128() -> u128 {
    let mut buf = [0u8; 16];
    if foundation::tls::fill_random(&mut buf).is_ok() {
        return u128::from_be_bytes(buf);
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos
        ^ (u128::from(std::process::id()) << 64)
        ^ u128::from(SEQ.fetch_add(1, Ordering::Relaxed))
        ^ 0x9e37_79b9_7f4a_7c15_9e37_79b9_7f4a_7c15
}

/// Parent-directory trust predicate, shared by fdio, the
/// fallback, and audit preflight: owned by us or root, and not
/// group/world-writable (0o022, matching lib.rs tool-dir
/// trust). A sticky directory is the one exception: only the
/// entry owner can rename/delete inside it, so a sticky /tmp
/// ancestor does not let another account swap our subdir.
/// An own-group-writable parent is NOT trusted: every group
/// member could swap/delete the audit/prefs entry.
#[cfg(unix)]
pub(crate) fn dir_trusted(mode: u32, uid: u32, euid: u32) -> bool {
    (uid == euid || uid == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

#[cfg(unix)]
pub(crate) fn euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: plain libc getter.
    unsafe { geteuid() }
}

/// `access(2)` probe: `mode` is R_OK=4/W_OK=2/X_OK=1 bits.
/// Group class, ACLs, and read-only mounts decide the answer,
/// where raw mode bits cannot.
#[cfg(unix)]
fn unix_access(path: &Path, mode: i32) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    extern "C" {
        fn access(pathname: *const std::ffi::c_char, mode: i32) -> i32;
    }
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: cpath is a valid NUL-terminated string.
    unsafe { access(cpath.as_ptr(), mode) == 0 }
}

fn split_parent_file(path: &Path) -> Option<(PathBuf, std::ffi::OsString)> {
    let file = path.file_name()?.to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Some((parent, file))
}

#[cfg(target_os = "macos")]
fn canonical_macos_parent(parent: &Path) -> PathBuf {
    for link in ["/tmp", "/var", "/etc"] {
        let link_path = Path::new(link);
        let is_canonical = std::fs::read_link(link_path)
            .map(|t| t.to_str() == Some(&format!("private{link}")))
            .unwrap_or(false);
        if is_canonical {
            if let Ok(rest) = parent.strip_prefix(link_path) {
                return Path::new("/private").join(&link[1..]).join(rest);
            }
        }
    }
    parent.to_path_buf()
}

/// Short temp-file name for atomic saves: the destination name
/// itself can approach NAME_MAX (255 bytes), so embedding it in
/// `.{name}.tmp-...` overflowed and made long-named prefs/audit
/// files unsaveable. A hashed fixed-length name stays far below
/// NAME_MAX regardless of the destination name.
fn short_temp_name(file_name: &str, nonce: u128, seq: u64, attempt: u32) -> String {
    // FNV-1a over the destination name: uniqueness only needs to
    // separate concurrent saves, and O_EXCL creation plus the
    // pid/nonce/seq/attempt suffixes do the rest.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in file_name.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(
        ".cfw-{hash:016x}-{}-{nonce:x}-{seq}-{attempt}.tmp",
        std::process::id()
    )
}

/// What a write expects to find at the destination, re-verified
/// in the pinned directory immediately before the rename so the
/// entry replaced is the entry that was validated.
#[derive(Clone, Copy)]
pub(crate) enum Expected<'a> {
    /// No content expectation, but the destination identity
    /// (including absence) must not change since validation.
    Any,
    /// Destination must still not exist.
    Absent,
    /// Destination must still hold exactly these bytes.
    Contents(&'a [u8]),
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod fdio {
    #[cfg(target_os = "macos")]
    use super::canonical_macos_parent;
    use super::{short_temp_name, split_parent_file, Expected};
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::path::{Component, Path};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0o100;
        pub const O_EXCL: i32 = 0o200;
        pub const O_NONBLOCK: i32 = 0o4000;
        pub const O_DIRECTORY: i32 = 0o200_000;
        pub const O_NOFOLLOW: i32 = 0o400_000;
        pub const O_CLOEXEC: i32 = 0o2_000_000;
    }
    #[cfg(target_os = "macos")]
    mod flags {
        pub const O_RDONLY: i32 = 0;
        pub const O_WRONLY: i32 = 1;
        pub const O_CREAT: i32 = 0x200;
        pub const O_EXCL: i32 = 0x800;
        pub const O_NONBLOCK: i32 = 0x4;
        pub const O_DIRECTORY: i32 = 0x10_0000;
        pub const O_NOFOLLOW: i32 = 0x100;
        pub const O_CLOEXEC: i32 = 0x100_0000;
    }
    use flags::*;

    extern "C" {
        fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: u32) -> i32;
        fn renameat(
            olddirfd: i32,
            oldpath: *const std::ffi::c_char,
            newdirfd: i32,
            newpath: *const std::ffi::c_char,
        ) -> i32;
        fn unlinkat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32) -> i32;
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let cname = c_name(name)?;
        // SAFETY: cname is a valid NUL-terminated string for the
        // call; dir is a live directory fd. The mode argument is
        // consumed only with O_CREAT.
        let fd = unsafe { openat(dir.as_raw_fd(), cname.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by openat and is owned by
        // nobody else.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Pin `parent` by walking each component relative to the
    /// previous fd with O_NOFOLLOW, creating missing components
    /// 0700 first when `create` is set. A symlinked or
    /// non-directory component fails the walk at the moment of
    /// use, not at an earlier check.
    fn check_dir_trusted(dir: &File) -> io::Result<()> {
        let meta = dir.metadata()?;
        if !meta.is_dir() || !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "parent directory is group/world-writable or owned by another user; refusing to trust it",
            ));
        }
        Ok(())
    }

    fn open_parent(parent: &Path, create: bool) -> io::Result<File> {
        #[cfg(target_os = "macos")]
        let parent = canonical_macos_parent(parent);
        let mut cur = if parent.is_absolute() {
            File::open("/")?
        } else {
            File::open(".")?
        };
        // Every component, not just the final parent: a
        // group/world-writable or foreign-owned ancestor can
        // rename the final parent and plant a replacement.
        check_dir_trusted(&cur)?;
        for comp in parent.components() {
            let name = match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir => OsStr::new(".."),
                Component::Normal(name) => name,
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path has a platform prefix",
                    ))
                }
            };
            let mut created = false;
            if create && name != ".." {
                let cname = c_name(name)?;
                // SAFETY: as open_at. EEXIST is fine: the
                // no-follow open below verifies what is there is
                // a real directory, not a planted link.
                let rc = unsafe { mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o700) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(17) {
                        return Err(err);
                    }
                } else {
                    created = true;
                }
            }
            cur = open_at(
                &cur,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            )?;
            if created {
                // Exact mode regardless of umask: mkdirat(0o700)
                // under umask 0777 minted a 0000 directory the
                // save then could not use (fallback parity).
                use std::os::unix::fs::PermissionsExt as _;
                cur.set_permissions(std::fs::Permissions::from_mode(0o700))?;
            }
            check_dir_trusted(&cur)?;
        }
        Ok(cur)
    }

    fn same_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.mode() == b.mode()
            && a.uid() == b.uid()
            && a.nlink() == b.nlink()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
    }

    /// Open the final component no-follow/nonblocking in the
    /// pinned directory. `Ok(None)` = absent; a symlink fails
    /// with ELOOP and a FIFO opens but fails the regular check
    /// in callers.
    fn open_final(dir: &File, file: &OsStr) -> io::Result<Option<File>> {
        match open_at(dir, file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn read_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
        let (parent, file) = split_parent_file(path)
            .ok_or_else(|| format!("{} has no file name", path.display()))?;
        let dir = open_parent(&parent, false).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                format!("{}: not found", path.display())
            } else {
                format!("{}: {e}", path.display())
            }
        })?;
        // Same parent-trust rule as writes: a group/world-
        // writable parent means the entry could have been
        // swapped by another account; do not trust its bytes.
        {
            let meta = dir.metadata().map_err(|e| e.to_string())?;
            if !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
                return Err(format!(
                    "{}: parent directory is group/world-writable or owned by another user; refusing to trust the file",
                    path.display()
                ));
            }
        }
        let handle = open_final(&dir, &file)
            .map_err(|e| {
                format!(
                    "{} is not a regular file (symlinks refused): {e}",
                    path.display()
                )
            })?
            .ok_or_else(|| format!("{}: not found", path.display()))?;
        let meta = handle.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        // Group/world-writable or other-owned prefs/audit bytes
        // could have been planted by another account.
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is group/world-writable; refusing to trust it",
                path.display()
            ));
        }
        {
            extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: plain libc getter.
            let euid = unsafe { geteuid() };
            if euid != 0 && meta.uid() != euid {
                return Err(format!(
                    "{} is owned by another user; refusing to trust it",
                    path.display()
                ));
            }
        }
        let mut buf = Vec::new();
        (&handle)
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() as u64 > cap {
            return Err(format!("{} exceeds {cap} byte limit", path.display()));
        }
        // The file must not have changed under the read: an
        // in-place rewrite racing the metadata check could
        // otherwise pair a regular-file verdict with contents
        // that were never validated as a whole.
        let after = handle.metadata().map_err(|e| e.to_string())?;
        if !same_identity(&meta, &after) || buf.len() as u64 != meta.len() {
            return Err(format!(
                "{} changed while being read; refusing a torn snapshot",
                path.display()
            ));
        }
        Ok(buf)
    }

    /// Identity of the current destination, refusing a
    /// symlinked/non-regular/hardlinked entry. `Ok(None)` =
    /// absent.
    fn destination_identity(
        dir: &File,
        file: &OsStr,
        path: &Path,
    ) -> Result<Option<(u64, u64)>, String> {
        let Some(handle) = open_final(dir, file).map_err(|e| {
            format!(
                "{} is not a regular file (symlinks refused); not overwritten: {e}",
                path.display()
            )
        })?
        else {
            return Ok(None);
        };
        let meta = handle.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!(
                "{} is not a regular file (symlinks refused); not overwritten",
                path.display()
            ));
        }
        if meta.nlink() > 1 {
            return Err(format!(
                "{} is hardlinked; refusing to fork it by rename",
                path.display()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is group/world-accessible; refusing to overwrite it (expected 0600)",
                path.display()
            ));
        }
        {
            extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: plain libc getter.
            let euid = unsafe { geteuid() };
            if euid != 0 && meta.uid() != euid {
                return Err(format!(
                    "{} is owned by another user; not overwritten",
                    path.display()
                ));
            }
        }
        Ok(Some((meta.dev(), meta.ino())))
    }

    pub fn write_atomic(
        path: &Path,
        bytes: &[u8],
        mode: u32,
        expected: Expected<'_>,
    ) -> Result<(), String> {
        let (parent, file) = split_parent_file(path)
            .ok_or_else(|| format!("{} has no file name", path.display()))?;
        let dir = open_parent(&parent, true).map_err(|e| e.to_string())?;
        // A pre-existing group/world-writable final parent lets
        // another account delete/replace the audit/prefs entry
        // between runs (rollback/fork the no-clobber logic cannot
        // see) and plant temp names: refuse to persist there.
        {
            let meta = dir.metadata().map_err(|e| e.to_string())?;
            if !super::dir_trusted(meta.mode(), meta.uid(), super::euid()) {
                return Err(format!(
                    "{}: parent directory is group/world-writable or owned by another user; refusing to save audit/preferences there",
                    path.display()
                ));
            }
        }
        let before = destination_identity(&dir, &file, path)?;
        let file_name = file.to_string_lossy().into_owned();
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = super::os_random_u128();
        for attempt in 0..16u32 {
            let tmp_name = short_temp_name(
                &file_name,
                nonce,
                SEQ.fetch_add(1, Ordering::Relaxed),
                attempt,
            );
            let tmp = OsStr::new(&tmp_name);
            let mut handle = match open_at(
                &dir,
                tmp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                mode,
            ) {
                Ok(h) => h,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            };
            let cleanup = |dir: &File, tmp: &OsStr| {
                if let Ok(c_tmp) = c_name(tmp) {
                    // SAFETY: c_tmp valid; unlinkat in the pinned
                    // directory only ever names our own temp.
                    unsafe { unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
                }
            };
            // Exact mode regardless of umask (an extreme umask
            // otherwise leaves a 0000 file reported as saved).
            {
                use std::os::unix::fs::PermissionsExt as _;
                if let Err(e) = handle.set_permissions(std::fs::Permissions::from_mode(mode)) {
                    drop(handle);
                    cleanup(&dir, tmp);
                    return Err(e.to_string());
                }
            }
            if let Err(e) = handle.write_all(bytes).and_then(|()| handle.sync_all()) {
                drop(handle);
                cleanup(&dir, tmp);
                return Err(e.to_string());
            }
            drop(handle);
            // Re-verify the destination in the pinned directory
            // immediately before the rename: same entry that was
            // validated (identity, still regular/single-link),
            // and for the audit log the exact bytes that passed
            // no-clobber verification. A swap since validation
            // is refused, never renamed over.
            let recheck = destination_identity(&dir, &file, path).and_then(|now| {
                if now != before {
                    return Err(format!(
                        "{} changed since it was validated; not overwritten",
                        path.display()
                    ));
                }
                match expected {
                    Expected::Any => Ok(()),
                    Expected::Absent if now.is_none() => Ok(()),
                    Expected::Absent => Err(format!(
                        "{} appeared since it was validated; not overwritten",
                        path.display()
                    )),
                    Expected::Contents(want) => {
                        let handle = open_final(&dir, &file)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| {
                                format!("{} vanished since validation", path.display())
                            })?;
                        let mut got = Vec::new();
                        (&handle)
                            .take(want.len() as u64 + 1)
                            .read_to_end(&mut got)
                            .map_err(|e| e.to_string())?;
                        if got != want {
                            return Err(format!(
                                "{} changed since it was validated; not overwritten",
                                path.display()
                            ));
                        }
                        Ok(())
                    }
                }
            });
            if let Err(e) = recheck {
                cleanup(&dir, tmp);
                return Err(e);
            }
            let c_tmp = c_name(tmp).map_err(|e| e.to_string())?;
            let c_file = c_name(&file).map_err(|e| e.to_string())?;
            // SAFETY: both names are valid NUL-terminated
            // strings; dir is the pinned parent fd for both.
            let rc = unsafe {
                renameat(
                    dir.as_raw_fd(),
                    c_tmp.as_ptr(),
                    dir.as_raw_fd(),
                    c_file.as_ptr(),
                )
            };
            if rc != 0 {
                let e = io::Error::last_os_error();
                cleanup(&dir, tmp);
                return Err(e.to_string());
            }
            // Fsync the directory so the rename itself is
            // durable; without it a crash can resurrect the old
            // audit/prefs file after a reported save.
            // Durability is part of the save claim: if the
            // directory cannot be synced, say so instead of
            // reporting a save a crash can resurrect away.
            dir.sync_all()
                .map_err(|e| format!("saved {} but directory sync failed: {e}", path.display()))?;
            return Ok(());
        }
        Err("could not create a unique temp file".into())
    }
}

/// Read a whole text file with a hard size cap (hostile/oversized
/// files are refused by name instead of being loaded unbounded).
/// Symlinked final components and parent components are refused
/// at open time (fd-relative where supported), never followed.
pub fn read_text_bounded(path: &Path, cap: u64) -> Result<String, String> {
    let buf = read_bytes_bounded(path, cap)?;
    String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn read_bytes_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    fdio::read_bounded(path, cap)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn read_bytes_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    read_bytes_bounded_fallback(path, cap)
}

/// `FILE_ATTRIBUTE_REPARSE_POINT`: set on symlinks, junctions,
/// and every other Windows reparse point.
#[cfg(any(windows, test))]
fn windows_reparse_point(file_attributes: u32) -> bool {
    file_attributes & 0x0000_0400 != 0
}

/// Refuse symlinked/reparse parent components in the fallback
/// path too: only checking the final component let a planted
/// parent link redirect prefs/audit reads and writes into
/// another directory in steady state, not just in a swap window.
#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn refuse_symlinked_parents(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    let comps: Vec<_> = path.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        if i + 1 == comps.len() {
            break; // final component checked by callers
        }
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            #[cfg(windows)]
            let reparse = {
                use std::os::windows::fs::MetadataExt as _;
                windows_reparse_point(meta.file_attributes())
            };
            #[cfg(not(windows))]
            let reparse = false;
            if meta.file_type().is_symlink() || reparse {
                return Err(format!(
                    "{}: parent component {} is a symlink/reparse point; refused",
                    path.display(),
                    cur.display()
                ));
            }
            // Same trust predicate as fdio on Unix: a
            // group/world-writable or foreign-owned ancestor
            // can swap the final parent. (Windows: no ACL
            // check in std; reparse refusal above only.)
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.is_dir() && !dir_trusted(meta.mode(), meta.uid(), euid()) {
                    return Err(format!(
                        "{}: parent component {} is group/world-writable or owned by another user; refused",
                        path.display(),
                        cur.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn read_bytes_bounded_fallback(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    refuse_symlinked_parents(path)?;
    // Path-based fallback: refuse a symlinked/reparse final
    // component by metadata before opening (on Windows a plain
    // open follows it to the target, so a planted prefs/audit
    // symlink would be read through), then make the open itself
    // no-follow — O_NOFOLLOW on Unix, FILE_FLAG_OPEN_REPARSE_POINT
    // on Windows — so a swap between the metadata check and the
    // open still cannot redirect the read; the opened handle is
    // re-checked before any bytes are read.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(format!(
                "{} is not a regular file (symlinks refused)",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("{}: not found", path.display()));
        }
        Err(e) => return Err(e.to_string()),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW|O_NONBLOCK, BSD values (Linux/Android/macOS
        // take the fd-relative path above).
        opts.custom_flags(0x0100 | 0x0004);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point
        // itself instead of following it to its target.
        opts.custom_flags(0x0020_0000);
    }
    let handle = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("{}: not found", path.display())
        } else {
            format!(
                "{} is not a regular file (symlinks refused): {e}",
                path.display()
            )
        }
    })?;
    let meta = handle.metadata().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if windows_reparse_point(meta.file_attributes()) {
            return Err(format!(
                "{} is not a regular file (symlinks refused)",
                path.display()
            ));
        }
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o022 != 0 || (euid() != 0 && meta.uid() != euid()) {
            return Err(format!(
                "{} is group/world-writable or owned by another user; refusing to trust it",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    (&handle)
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > cap {
        return Err(format!("{} exceeds {cap} byte limit", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let after = handle.metadata().map_err(|e| e.to_string())?;
        if after.dev() != meta.dev()
            || after.ino() != meta.ino()
            || after.mode() != meta.mode()
            || after.nlink() != meta.nlink()
            || after.len() != meta.len()
            || after.mtime() != meta.mtime()
            || after.mtime_nsec() != meta.mtime_nsec()
            || buf.len() as u64 != meta.len()
        {
            return Err(format!(
                "{} changed while being read; refusing a torn snapshot",
                path.display()
            ));
        }
    }
    Ok(buf)
}

/// Atomic save: unique exclusively-created temp in the pinned
/// parent directory (never follows a planted symlink at a
/// predictable name), fsync, rename over, directory fsync.
/// Refuses to replace a symlink / non-regular file / hardlink,
/// and re-verifies the destination (identity, plus `expected`
/// contents) immediately before the rename.
pub(crate) fn write_bytes_atomic(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    expected: Expected<'_>,
) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        fdio::write_atomic(path, bytes, mode, expected)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        write_bytes_atomic_fallback(path, bytes, mode, expected)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn destination_check_fallback(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "{} is not a regular file (symlinks refused); not overwritten",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() > 1 {
                    return Err(format!(
                        "{} is hardlinked; refusing to fork it by rename",
                        path.display()
                    ));
                }
                // Mirror the fd-relative destination checks: a
                // group/world-accessible or foreign-owned entry
                // is not overwritten just because this platform
                // takes the path-based fallback.
                if meta.mode() & 0o077 != 0 {
                    return Err(format!(
                        "{} is group/world-accessible; refusing to overwrite it (expected 0600)",
                        path.display()
                    ));
                }
                if euid() != 0 && meta.uid() != euid() {
                    return Err(format!(
                        "{} is owned by another user; not overwritten",
                        path.display()
                    ));
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn write_bytes_atomic_fallback(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    expected: Expected<'_>,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let _ = mode;
    refuse_symlinked_parents(path)?;
    let existed_before = destination_check_fallback(path)?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            // Remember which components we create: under a
            // group-writable umask (002/007) they would fail
            // the strict parent-trust re-check below, so
            // tighten exactly the dirs we minted to 0700.
            #[cfg(unix)]
            let missing: Vec<std::path::PathBuf> = {
                let mut v = Vec::new();
                let mut cur = Some(dir);
                while let Some(d) = cur {
                    if d.as_os_str().is_empty() || d.exists() {
                        break;
                    }
                    v.push(d.to_path_buf());
                    cur = d.parent();
                }
                v
            };
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            for d in &missing {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
            }
            // create_dir_all traverses planted links happily;
            // re-check what now stands before writing through it.
            refuse_symlinked_parents(path)?;
        }
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crabby-firewall".into());
    for attempt in 0..16u32 {
        let nonce = os_random_u128();
        let tmp = path.with_file_name(short_temp_name(
            &name,
            nonce,
            SEQ.fetch_add(1, Ordering::Relaxed),
            attempt,
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                // Exact mode regardless of umask, as in the
                // fd-relative path: an extreme umask otherwise
                // leaves a 0000 file reported as saved.
                #[cfg(unix)]
                let r = {
                    use std::os::unix::fs::PermissionsExt as _;
                    f.set_permissions(std::fs::Permissions::from_mode(mode))
                        .and_then(|()| f.write_all(bytes))
                        .and_then(|()| f.sync_all())
                };
                #[cfg(not(unix))]
                let r = f.write_all(bytes).and_then(|_| f.sync_all());
                drop(f);
                let r = r.map_err(|e| e.to_string()).and_then(|()| {
                    // Recheck destination + expected contents
                    // immediately before the rename.
                    let exists_now = destination_check_fallback(path)?;
                    if exists_now != existed_before {
                        return Err(format!(
                            "{} changed since it was validated; not overwritten",
                            path.display()
                        ));
                    }
                    match expected {
                        Expected::Any => {}
                        Expected::Absent if !exists_now => {}
                        Expected::Absent => {
                            return Err(format!(
                                "{} appeared since it was validated; not overwritten",
                                path.display()
                            ))
                        }
                        Expected::Contents(want) => {
                            let got =
                                read_bytes_bounded(path, want.len() as u64).map_err(|_| {
                                    format!(
                                        "{} changed since it was validated; not overwritten",
                                        path.display()
                                    )
                                })?;
                            if got != want {
                                return Err(format!(
                                    "{} changed since it was validated; not overwritten",
                                    path.display()
                                ));
                            }
                        }
                    }
                    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
                });
                if r.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return r;
                }
                #[cfg(unix)]
                {
                    // Directory sync is part of the save claim,
                    // as in the fd-relative path: report a save
                    // a crash can resurrect away instead of
                    // claiming durability that was not achieved.
                    let dir = match path.parent() {
                        Some(d) if !d.as_os_str().is_empty() => d,
                        _ => Path::new("."),
                    };
                    let d = std::fs::File::open(dir).map_err(|e| {
                        format!("saved {} but directory sync failed: {e}", path.display())
                    })?;
                    d.sync_all().map_err(|e| {
                        format!("saved {} but directory sync failed: {e}", path.display())
                    })?;
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a unique temp file".into())
}

fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    write_bytes_atomic(path, text.as_bytes(), 0o600, Expected::Any)
}

// ------------------------------------------------------------- redaction
//
// Display/export text (log raw lines, backend warnings/detail,
// rule names/app paths, finding messages, Debug output) is
// untrusted and may carry a pasted credential (`token=...`,
// `password: ...`, `Authorization: Bearer ...`, URL userinfo).
// Redaction must run BEFORE any length cap: capping first can
// leave the first half of a secret that straddles the cap, and
// a redactor that then sees only the capped text may no longer
// recognise the truncated value as a secret at all. Callers
// therefore redact a bounded head that is several times the
// output cap (see `redact_before_cap`) and only then sanitize
// and cap; a secret starting inside the output region has its
// whole (possibly truncated-in-the-head) value replaced, and
// text beyond the head never reaches the output.

/// Fold fullwidth ASCII (`ｐａｓｓｗｏｒｄ`, `Ｂｅａｒｅｒ`,
/// `＝`) to plain ASCII for matching. The original token text
/// is preserved in output wherever possible; only the
/// comparison is folded.
fn fold_fullwidth(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        _ => c,
    }
}

/// Last `max_bytes` of `s` on a char boundary. Key candidates
/// are bounded through this before any matching, so a hostile
/// token cannot make matching scan an unbounded prefix for
/// every separator/delimiter it contains (quadratic blowup).
fn tail_bounded(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// First `max_bytes` of `s` on a char boundary.
fn head_bounded(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Parse an HTML entity at the start of `s` (`&#119;`,
/// `&#x77`, `&#0000061;`, `&equals`, `&colon;`): numeric
/// decimal/hex with optional semicolon and leading zeros, and
/// the named separator/quote entities. Returns the decoded
/// char and bytes consumed. Digit runs are capped so a
/// hostile entity cannot overflow or scan unboundedly.
fn parse_entity_at(s: &str) -> Option<(char, usize)> {
    let rest = s.strip_prefix('&')?;
    if let Some(num) = rest.strip_prefix('#') {
        let (digits, hex) = match num.strip_prefix(['x', 'X']) {
            Some(hex_digits) => (hex_digits, true),
            None => (num, false),
        };
        let digit_len = digits
            .bytes()
            .take_while(|b| {
                if hex {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            })
            .count();
        if digit_len == 0 || digit_len > 12 {
            return None;
        }
        let value = u32::from_str_radix(&digits[..digit_len], if hex { 16 } else { 10 }).ok()?;
        let decoded = char::from_u32(value)?;
        let mut consumed = s.len() - digits.len() + digit_len;
        if s[consumed..].starts_with(';') {
            consumed += 1;
        }
        return Some((decoded, consumed));
    }
    for (name, decoded) in [
        ("equals", '='),
        ("colon", ':'),
        ("quot", '"'),
        ("apos", '\''),
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
    ] {
        if let Some(after) = rest.strip_prefix(name) {
            let mut consumed = 1 + name.len();
            if after.starts_with(';') {
                consumed += 1;
            }
            return Some((decoded, consumed));
        }
    }
    None
}

/// Parse a `\uXXXX` / `\u{XXXX}` / `\xXX` escape at the start
/// of `s` (`pass\u0077ord`, `password\x3d...`).
fn parse_escape_at(s: &str) -> Option<(char, usize)> {
    let rest = s.strip_prefix('\\')?;
    if let Some(hex) = rest.strip_prefix('u') {
        if let Some(braced) = hex.strip_prefix('{') {
            let digit_len = braced.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            if digit_len == 0 || digit_len > 6 || !braced[digit_len..].starts_with('}') {
                return None;
            }
            let value = u32::from_str_radix(&braced[..digit_len], 16).ok()?;
            return Some((char::from_u32(value)?, 2 + 1 + digit_len + 1));
        }
        if hex.len() < 4 || !hex[..4].bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u32::from_str_radix(&hex[..4], 16).ok()?;
        return Some((char::from_u32(value)?, 2 + 4));
    }
    if let Some(hex) = rest.strip_prefix('x') {
        if hex.len() < 2 || !hex[..2].bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u32::from_str_radix(&hex[..2], 16).ok()?;
        return Some((char::from_u32(value)?, 2 + 2));
    }
    None
}

/// Decode every entity/escape in `raw` in one bounded pass.
/// Used for key matching only: the original spelling stays in
/// the output, so innocent entity text is not rewritten.
fn decode_escapes_all(raw: &str) -> String {
    if !raw.contains(['&', '\\']) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        let parsed = match rest.as_bytes()[0] {
            b'&' => parse_entity_at(rest),
            b'\\' => parse_escape_at(rest),
            _ => None,
        };
        match parsed {
            Some((decoded, consumed)) => {
                // A decoded control/format char is a segment
                // boundary, never key material.
                if decoded.is_control() {
                    out.push(' ');
                } else {
                    out.push(decoded);
                }
                rest = &rest[consumed..];
            }
            None => {
                let ch_len = rest.chars().next().map_or(1, char::len_utf8);
                out.push_str(&rest[..ch_len]);
                rest = &rest[ch_len..];
            }
        }
    }
    out
}

/// Normalise encoded separators in free text in one bounded
/// pass: entity/escape/fullwidth spellings of `=` and `:`
/// (`password&#61SECRET`, `password&equalsSECRET`,
/// `password\x3dSECRET`, `password＝SECRET`) become the plain
/// separator a downstream decoder would see. Only sequences
/// decoding to a separator are rewritten; letter entities are
/// decoded for key matching only (see `key_segments`), so
/// innocent text keeps its spelling.
fn normalize_separator_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let c = rest.chars().next().unwrap_or('\0');
        let folded = fold_fullwidth(c);
        if folded != c && matches!(folded, '=' | ':') {
            out.push(folded);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let parsed = match rest.as_bytes()[0] {
            b'&' => parse_entity_at(rest),
            b'\\' => parse_escape_at(rest),
            _ => None,
        };
        match parsed {
            Some((decoded, consumed)) if matches!(fold_fullwidth(decoded), '=' | ':') => {
                out.push(fold_fullwidth(decoded));
                rest = &rest[consumed..];
            }
            _ => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out
}

fn percent_decode_key(raw: &str) -> String {
    // Bounded repeated decoding: `pass%77ord`, `%70assword`, and
    // double-encoded spellings must match the plain key, while a
    // hostile key cannot make decoding unbounded.
    let mut cur = raw.to_string();
    for _ in 0..3 {
        let bytes = cur.as_bytes();
        let mut out = String::with_capacity(cur.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let hex = &cur[i + 1..i + 3];
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    if v.is_ascii_graphic() {
                        out.push(v as char);
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
            }
            let ch_len = cur[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&cur[i..i + ch_len]);
            i += ch_len;
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

/// Bounded decoded spelling of a key candidate: tail-bound
/// first (matching only ever needs the tail — suffix keys,
/// last compound segment — and an unbounded raw made
/// per-separator matching quadratic), then percent, entity
/// and escape spellings decode in bounded rounds so
/// `pass&#119;ord` and `pass\u0077ord` match the plain key.
fn decoded_key_text(raw: &str) -> String {
    let mut decoded = tail_bounded(raw, 512).to_string();
    for _ in 0..3 {
        let next = decode_escapes_all(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
}

fn key_segments(raw: &str) -> Vec<String> {
    let decoded = decoded_key_text(raw);
    let trimmed = decoded.trim_matches(|c: char| {
        matches!(
            fold_fullwidth(c),
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    let mut segments: Vec<String> = Vec::new();
    // Normalise plural/digit suffixes per segment:
    // `passwords`, `token2`, `password123`, `apiKeys` are the
    // same secret keys, not new vocabulary.
    let normalize = |seg: &str| -> String {
        let lower = seg.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches(|c: char| c.is_ascii_digit());
        let trimmed = if trimmed.ends_with('s')
            && matches!(
                &trimmed[..trimmed.len() - 1],
                "password"
                    | "token"
                    | "key"
                    | "credential"
                    | "secret"
                    | "session"
                    | "cookie"
                    | "auth"
                    | "passwd"
                    | "passphrase"
                    | "signature"
                    | "code"
            ) {
            &trimmed[..trimmed.len() - 1]
        } else {
            trimmed
        };
        trimmed.to_string()
    };
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in trimmed.chars() {
        let c = fold_fullwidth(c);
        if c.is_ascii_alphanumeric() {
            // CamelCase compound keys (`passwordHash`,
            // `apiKeyId`) segment like `password_hash`.
            if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                segments.push(normalize(&cur));
                cur = String::new();
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            cur.push(c);
        } else {
            if !cur.is_empty() {
                segments.push(normalize(&cur));
                cur = String::new();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        segments.push(normalize(&cur));
    }
    segments
}

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "pass",
    "token",
    "secret",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "privatekey",
    "accesskey",
    "secretkey",
    "sessionkey",
    "sshkey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "session",
    "sessionid",
    "cookie",
    "bearer",
    "response",
    "otp",
    "pin",
    "clientid",
    "signature",
    "sig",
    "sid",
    "jwt",
    "authcode",
    "oauthcode",
    "passcode",
    "verificationcode",
    "securitycode",
    "accesscode",
    "resetcode",
];

/// Qualifier vocabulary that may follow a secret segment in a
/// compound key name (`token_value`, `x-api-key`,
/// `password_hash`, `authorization_header`): the compound is
/// a bare key whose value is the next token, not a glued
/// secret. A remainder that is only qualifiers is never
/// treated as the secret value itself.
const KEY_QUALIFIERS: &[&str] = &[
    "value",
    "hash",
    "id",
    "pem",
    "code",
    "key",
    "token",
    "secret",
    "auth",
    "credential",
    "credentials",
    "session",
    "cookie",
    "bearer",
    "basic",
    "digest",
    "response",
    "access",
    "refresh",
    "client",
    "private",
    "public",
    "api",
    "x",
    "aws",
    "csrf",
    "proxy",
    "set",
    "signature",
    "sig",
    "sid",
    "jwt",
    "oauth",
    "ssh",
    "signing",
    "encryption",
    "master",
    "primary",
    "header",
    "type",
    "name",
    "field",
    "data",
    "text",
    "info",
    "expiry",
    "expires",
    "ttl",
    "enabled",
    "required",
    "policy",
    "provider",
    "issuer",
    "audience",
    "scope",
    "algorithm",
    "alg",
    "version",
    "status",
    "state",
    "count",
    "length",
    "size",
    "format",
    "path",
    "file",
    "dir",
    "url",
    "host",
    "user",
    "username",
    "account",
    "tenant",
    "region",
    "env",
    "mode",
    "level",
    "group",
    "role",
    "permission",
    "permissions",
    "settings",
    "config",
    "options",
    "option",
    "setting",
    "flag",
    "flags",
    "check",
    "valid",
    "validation",
    "verification",
    "reset",
    "change",
    "update",
    "create",
    "login",
    "logout",
    "register",
    "recovery",
    "forgot",
    "confirm",
    "confirmation",
    "current",
    "new",
    "old",
    "previous",
    "temporary",
    "temp",
    "one",
    "time",
    "once",
    "otp",
    "pin",
    "question",
    "answer",
    "hint",
    "strength",
    "quality",
    "entropy",
    "age",
    "attempt",
    "attempts",
    "limit",
    "maximum",
    "minimum",
    "min",
    "max",
    "rule",
    "rules",
    "complexity",
    "rotation",
    "rotate",
    "revoked",
    "revoke",
    "active",
    "inactive",
    "exists",
    "present",
    "missing",
    "empty",
    "match",
    "matches",
    "salt",
    "nonce",
    "challenge",
    "grant",
    "flow",
    "endpoint",
    "redirect",
    "callback",
    "return",
    "next",
];

/// Whether a contiguous segment run spells a secret key:
/// `token_value`, `password_hash`, `api_key_id`,
/// `private_key_pem`, `auth_code` / `oauth_code` (bare `code`
/// alone is a status code, not a secret), any compound whose
/// last segment is `key` (`ssh_key`, `signing_key`,
/// `primary_key` — fail-closed), and exact `key`. Segment
/// boundaries keep `monkey`/`hotkey`/`author`/`secretary`
/// (single segments merely containing a key) innocent. Runs
/// are capped at 4 segments / 32 joined chars so matching a
/// many-segment candidate stays linear in the candidate.
fn segment_run_secret(segments: &[String]) -> bool {
    if segments.len() >= 2 && segments.last().is_some_and(|seg| seg == "key") {
        return true;
    }
    if segments.len() == 1 && segments[0] == "key" {
        return true;
    }
    if segments.windows(2).any(|pair| {
        pair[1] == "code"
            && matches!(
                pair[0].as_str(),
                "auth"
                    | "oauth"
                    | "pass"
                    | "verification"
                    | "security"
                    | "access"
                    | "reset"
                    | "confirmation"
                    | "otp"
                    | "mfa"
            )
    }) {
        return true;
    }
    for i in 0..segments.len() {
        let mut joined = String::new();
        for seg in segments.iter().skip(i).take(4) {
            if joined.len() + seg.len() > 32 {
                break;
            }
            joined.push_str(seg);
            if SECRET_KEYS.contains(&joined.as_str()) {
                return true;
            }
        }
    }
    false
}

fn secret_key_name(raw: &str) -> bool {
    if raw.len() < 3 {
        return false;
    }
    // Fast reject: every secret key spelling contains one of
    // these cores once decoded, so a decoded candidate with
    // none of them (the common case in separator/delimiter
    // floods) needs no segmenting. Non-ASCII (fullwidth)
    // candidates take the full path.
    let decoded = decoded_key_text(raw);
    if decoded.is_ascii() {
        let lower = decoded.to_ascii_lowercase();
        const CORES: &[&str] = &[
            "pass",
            "pwd",
            "token",
            "secret",
            "key",
            "auth",
            "credential",
            "session",
            "cookie",
            "bearer",
            "response",
            "otp",
            "pin",
            "client",
            "sig",
            "sid",
            "jwt",
            "code",
        ];
        if !CORES.iter().any(|core| lower.contains(core)) {
            return false;
        }
    }
    let segments = key_segments(raw);
    let key: String = segments.concat();
    // Suffix matching: `x-api-key`, `auth_token`, `csrf-token`,
    // `aws_secret_access_key`, `proxy-authorization` are the
    // same secret keys with a prefix, not new vocabulary.
    // (`key` is deliberately not in `SECRET_KEYS`: suffix
    // matching it would redact `monkey=`/`hotkey=`; compound
    // and exact `key` are handled segment-wise instead.)
    if SECRET_KEYS.iter().any(|k| key == *k || key.ends_with(k)) {
        return true;
    }
    segment_run_secret(&segments)
}

fn scheme_word(token: &str) -> bool {
    if token.len() > 64 {
        return false;
    }
    if token.is_ascii() {
        // Longest scheme word is 16 chars; compare in place
        // instead of allocating per token.
        let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ':'));
        return trimmed.len() <= 16
            && [
                "bearer",
                "basic",
                "digest",
                "negotiate",
                "ntlm",
                "token",
                "apikey",
                "api-key",
                "oauth",
                "hoba",
                "mutual",
                "aws4-hmac-sha256",
            ]
            .iter()
            .any(|word| trimmed.eq_ignore_ascii_case(word));
    }
    let folded: String = token.chars().map(fold_fullwidth).collect();
    matches!(
        folded
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ':'))
            .to_ascii_lowercase()
            .as_str(),
        "bearer"
            | "basic"
            | "digest"
            | "negotiate"
            | "ntlm"
            | "token"
            | "apikey"
            | "api-key"
            | "oauth"
            | "hoba"
            | "mutual"
            | "aws4-hmac-sha256"
    )
}

/// Position of the first unescaped `q` in `s` (a backslash-escaped
/// quote is value content, not the closing quote).
fn unescaped_quote_pos(s: &str, q: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == q {
            return Some(i);
        }
    }
    None
}

/// A token that is exactly a secret key (optionally punctuated,
/// e.g. `password:` or `"token"`): its value is the next token.
fn bare_secret_key(token: &str) -> bool {
    // Segmented compound keys count (`x-api-key`, `auth_token`,
    // `aws_secret_access_key`, `token_value`, `ssh_key`, exact
    // `key`): their value is the next token just like a bare
    // `password`. Arbitrary suffix matching does not: a value
    // merely ending in `secret` (`mysecret`) is one segment,
    // not a key, and treating it as one would keep it verbatim
    // while redacting the following token. `monkey`/`hotkey`
    // are single segments and stay innocent. Fullwidth and
    // entity/escape spellings segment like the plain key, so a
    // bare fullwidth key chains to the next token.
    let t = token.trim_end_matches([':', '=', '\u{ff1a}', '\u{ff1d}']);
    if t.contains('=') || t.contains('\u{ff1d}') {
        return false;
    }
    let segments = key_segments(t);
    if segments.is_empty() {
        return false;
    }
    let joined: String = segments.concat();
    if matches!(
        joined.as_str(),
        "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "clientsecret"
            | "proxyauthorization"
            | "setcookie"
    ) {
        return true;
    }
    if segment_run_secret(&segments) {
        return true;
    }
    // Concatenated compound key name (`tokenvalue`,
    // `authorizationheader`): no segment boundary for the
    // run check, but the qualifier remainder still makes it
    // a bare key whose value is the next token.
    prefix_glued_component(t) == PrefixGlued::BareKey
}

/// Key prefixes that may be glued directly to a secret value
/// with no delimiter at all (`passwordSECRET`,
/// `AuthorizationBearerSECRET`). Longest first so
/// `authorization`/`sessionid` win over shorter prefixes.
const GLUED_KEY_PREFIXES: &[&str] = &[
    "proxy-authorization",
    "proxy_authorization",
    "proxyauthorization",
    "authorization",
    "encryptionkey",
    "encryption-key",
    "encryption_key",
    "verificationcode",
    "accesstoken",
    "access-token",
    "access_token",
    "refreshtoken",
    "refresh-token",
    "refresh_token",
    "clientsecret",
    "client-secret",
    "client_secret",
    "privatekey",
    "private-key",
    "private_key",
    "passphrase",
    "credential",
    "credentials",
    "signature",
    "signingkey",
    "signing-key",
    "signing_key",
    "masterkey",
    "master-key",
    "master_key",
    "sessionid",
    "session-id",
    "session_id",
    "secretkey",
    "secret-key",
    "secret_key",
    "authtoken",
    "auth-token",
    "auth_token",
    "oauthcode",
    "oauth-code",
    "oauth_code",
    "password",
    "passwd",
    "passcode",
    "apikey",
    "api-key",
    "api_key",
    "sshkey",
    "ssh-key",
    "ssh_key",
    "idtoken",
    "session",
    "cookie",
    "bearer",
    "secret",
    "token",
    "digest",
    "basic",
    "jwt",
    "sig",
    "sid",
];

/// How a component starting with a secret-key prefix reads:
/// glued directly to its value (`passwordSECRET`), a bare
/// compound key name (`tokenvalue`, `passwordhash`,
/// `authorizationheader` — value is the next token), or
/// innocent (`passwordless`, `tokenize`, `secretary`,
/// `passwords` alone). A glued remainder must look like a
/// value (at least 4 chars with a digit/uppercase/non-
/// alphanumeric, or at least 10 chars) and must not be
/// qualifier/plural vocabulary. A remainder starting with
/// punctuation is the glued-delimiter case, handled
/// separately.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefixGlued {
    Secret,
    BareKey,
    Innocent,
}

fn prefix_glued_component(component: &str) -> PrefixGlued {
    let stripped = component.trim_start_matches(|c: char| {
        !fold_fullwidth(c).is_ascii_alphanumeric() && c != '&' && c != '\\' && c != '%'
    });
    // Shortest glued form is a 3-char prefix plus a 4-char
    // remainder; encoded spellings are longer, never shorter.
    if stripped.len() < 7 {
        return PrefixGlued::Innocent;
    }
    let head = head_bounded(stripped, 256);
    let mut decoded = head.to_string();
    for _ in 0..3 {
        let next = decode_escapes_all(&percent_decode_key(&decoded));
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let folded: String = decoded.chars().map(fold_fullwidth).collect();
    let lower = folded.to_ascii_lowercase();
    for prefix in GLUED_KEY_PREFIXES {
        let Some(remainder) = lower.strip_prefix(prefix) else {
            continue;
        };
        if remainder.is_empty()
            || !remainder
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            return PrefixGlued::Innocent;
        }
        let remainder_folded = &folded[prefix.len()..];
        // Qualifier/plural remainder is a compound key name,
        // not a glued value (`tokenValue`, `passwords`).
        let remainder_base = remainder
            .strip_suffix('s')
            .filter(|base| KEY_QUALIFIERS.contains(base))
            .unwrap_or(remainder);
        if KEY_QUALIFIERS.contains(&remainder_base) || matches!(remainder, "s" | "es") {
            return PrefixGlued::BareKey;
        }
        // Remainder length after decoding; a long component
        // truncated for decoding still counts as long.
        let remainder_len = if stripped.len() <= 256 {
            remainder.len()
        } else {
            stripped.len().saturating_sub(prefix.len())
        };
        return if remainder_len >= 4
            && (remainder_len >= 10
                || remainder_folded.chars().any(|c| {
                    c.is_ascii_digit() || c.is_ascii_uppercase() || !c.is_ascii_alphanumeric()
                }))
        {
            PrefixGlued::Secret
        } else {
            PrefixGlued::Innocent
        };
    }
    PrefixGlued::Innocent
}

/// Whether any structural component (or `-`/`_`/`.` sub-
/// component) of `token` is a prefix-glued secret. Components
/// are disjoint, so the scan stays linear in the token.
fn token_has_prefix_glued_secret(token: &str) -> bool {
    token
        .split(|c: char| {
            matches!(
                fold_fullwidth(c),
                '/' | '\\'
                    | '?'
                    | '&'
                    | ';'
                    | ','
                    | '='
                    | ':'
                    | '#'
                    | '@'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '"'
                    | '\''
                    | '`'
            )
        })
        .any(|component| {
            prefix_glued_component(component) == PrefixGlued::Secret
                || component
                    .split(['-', '_', '.'])
                    .any(|sub| prefix_glued_component(sub) == PrefixGlued::Secret)
        })
}

/// Last encoded `@` (`%40`, double-encoded `%2540`, triple
/// `%252540`) in `lower` (already lowercased), as
/// (start, length). An encoded `@` still bounds URL userinfo
/// for a downstream decoder.
fn encoded_at(lower: &str) -> Option<(usize, usize)> {
    ["%252540", "%2540", "%40"]
        .iter()
        .filter_map(|pat| lower.rfind(pat).map(|at| (at, pat.len())))
        .max_by_key(|(at, len)| (*at, *len))
}

/// Whether a URL authority userinfo candidate carries a
/// user/secret separator. `:` anywhere counts (existing
/// fail-closed behaviour for passwords containing `/`); the
/// other glued separators (`;`, `|`, `=`, `,`, `+`, ...) and
/// encoded spellings only count before the first `/`/`?`/`#`,
/// so a query pair after the host (`?email=user@host`) is not
/// mistaken for userinfo.
fn userinfo_has_secret_sep(userinfo: &str, encoded_at: bool) -> bool {
    let lower = userinfo.to_ascii_lowercase();
    let segment_end = userinfo.find(['/', '?', '#']).unwrap_or(userinfo.len());
    let segment = &userinfo[..segment_end];
    let lower_segment = &lower[..segment_end];
    if segment
        .chars()
        .any(|c| matches!(c, ':' | ';' | '|' | '=' | ',' | '+' | '&' | '~' | '^'))
        || ["%3a", "%253a", "%3b", "%7c", "%3d", "%2c", "%2b"]
            .iter()
            .any(|pat| lower_segment.contains(pat))
    {
        return true;
    }
    // Literal-`@` authority only: a colon after a `/` inside
    // the password still bounds userinfo at the last `@`.
    !encoded_at && userinfo.contains(':')
}

/// Start of the user in a bare `user<sep>secret@host` shape
/// (any glued separator, not just `:`), or `None` for a plain
/// `user@host`. The last separator that forms the shape wins,
/// so a preceding pair (`x=user;SECRET@host`) is preserved.
/// The user is alphanumerics plus `.`/`_`/`-`.
fn bare_userinfo_start(before: &str) -> Option<usize> {
    let mut found = None;
    for (i, c) in before.char_indices() {
        if !matches!(
            c,
            ':' | ';' | '|' | '=' | ',' | '+' | '&' | '~' | '^' | '*' | '!' | '$' | '%' | '#'
        ) {
            continue;
        }
        if i + c.len_utf8() >= before.len() {
            continue;
        }
        let user_start = before[..i]
            .rfind(|ch: char| {
                matches!(
                    ch,
                    '/' | '\\'
                        | '('
                        | '['
                        | '{'
                        | '"'
                        | '\''
                        | '<'
                        | '?'
                        | '#'
                        | ':'
                        | ';'
                        | '|'
                        | '='
                        | ','
                        | '+'
                        | '&'
                        | '~'
                        | '^'
                        | '*'
                        | '!'
                        | '$'
                        | '%'
                )
            })
            .map(|j| j + before[j..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let user = &before[user_start..i];
        if !user.is_empty()
            && user.chars().all(|ch| {
                fold_fullwidth(ch).is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')
            })
        {
            found = Some(user_start);
        }
    }
    if found.is_some() {
        return found;
    }
    // Encoded separator spellings (`user%3aSECRET@host`).
    let lower = before.to_ascii_lowercase();
    for pat in ["%253a", "%3a", "%3b", "%7c", "%3d", "%2c", "%2b"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(pat) {
            let i = from + rel;
            if i + pat.len() < before.len() {
                // Bound the backward scan: the user segment
                // immediately before the separator is enough.
                let window = tail_bounded(&before[..i], 128);
                let window_start = i - window.len();
                let user_start = window
                    .rfind(|ch: char| {
                        matches!(
                            ch,
                            '/' | '\\' | '(' | '[' | '{' | '"' | '\'' | '<' | '?' | '#'
                        )
                    })
                    .map(|j| window_start + j + 1)
                    .unwrap_or(window_start);
                let user = &before[user_start..i];
                if !user.is_empty()
                    && user
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
                {
                    found = Some(user_start);
                }
            }
            from = i + pat.len();
        }
    }
    found
}

fn credential_shaped(token: &str) -> bool {
    let t = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
    });
    (t.len() == 20
        && t.starts_with("AKIA")
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        || (t.len() > 24
            && (t.starts_with("ghp_")
                || t.starts_with("gho_")
                || t.starts_with("github_pat_")
                || t.starts_with("xoxb-")
                || t.starts_with("xoxp-")
                || t.starts_with("sk-ant-")
                || t.starts_with("sk-proj-")))
        || (t.len() > 40
            && t.starts_with("eyJ")
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
}

/// The suffix after a secret value inside one token. A secret
/// may itself contain the delimiter that ended the value
/// (`password=SECRET/TAIL`, `password=SECRET;TAIL`), so the
/// suffix is secret continuation until proven structural:
/// closing punctuation, a quoted structural continuation
/// (`,"user":"alice"`), or a known-innocent query pair
/// (`&next=home`) survives; everything else is dropped rather
/// than echoed as a fake path/query tail.
fn safe_value_suffix(suffix: &str, _quoted: bool) -> String {
    // Only closing punctuation survives. A structural-looking
    // continuation (`,"user":"..."`, `&next=...`) is
    // indistinguishable from secret continuation carrying the
    // credential in the next pair's value, so it is dropped
    // rather than echoed.
    if suffix
        .chars()
        .all(|c| matches!(c, ']' | ')' | '}' | '>' | ',' | '.' | ';' | ':' | '!' | '?'))
    {
        suffix.to_string()
    } else {
        String::new()
    }
}

/// Redact one whitespace-delimited token. Returns the replacement
/// and whether the following token is also a secret value (bare
/// key, empty `key=` value, `Authorization: Bearer`, or a quoted
/// value that continues past this token).
fn redact_token(token: &str) -> (String, bool) {
    if credential_shaped(token) {
        return ("[redacted]".into(), false);
    }
    // URL userinfo: scheme://user:pass@host (also schemeless
    // //user:pass@host, percent-encoded colon, encoded `@`,
    // and glued separators `user;pass@host`). The LAST `@`
    // bounds the authority: a password containing `@` must not
    // leave its tail visible as a fake host.
    let authority = token
        .find("://")
        .map(|i| i + 3)
        .or_else(|| token.find("//").map(|i| i + 2));
    if let Some(auth_start) = authority {
        let rest = &token[auth_start..];
        // The LAST `@` in the token bounds the authority even
        // when the password contains `/`, `?` or `#`: ending
        // at the first delimiter left the password tail
        // visible as a fake host/path.
        if let Some(at) = rest.rfind('@') {
            let userinfo = &rest[..at];
            if userinfo_has_secret_sep(userinfo, false) {
                return (
                    format!(
                        "{}[redacted]{}",
                        &token[..auth_start],
                        redact_token(&rest[at..]).0
                    ),
                    false,
                );
            }
        }
        // Encoded `@` (`https://user:SECRET%40example.com/`,
        // double-encoded `%2540`) bounds userinfo the same
        // way for a downstream decoder.
        let lower_rest = rest.to_ascii_lowercase();
        if let Some((at, at_len)) = encoded_at(&lower_rest) {
            let userinfo = &rest[..at];
            let host = &rest[at + at_len..];
            if userinfo_has_secret_sep(userinfo, true)
                && host
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '[')
            {
                return (
                    format!(
                        "{}[redacted]{}",
                        &token[..auth_start],
                        redact_token(&rest[at..]).0
                    ),
                    false,
                );
            }
        }
    } else {
        // Bare `user<sep>pass@host` with no scheme slashes, for
        // any glued separator (`user;SECRET@host`,
        // `user|SECRET@host`, `user=SECRET@host`). A plain
        // `user@host` has no separator and stays innocent.
        // With an authority present this is skipped: a query
        // pair after the host is not userinfo.
        if let Some(at) = token.rfind('@') {
            if let Some(user_start) = bare_userinfo_start(&token[..at]) {
                return (
                    format!(
                        "{}[redacted]{}",
                        &token[..user_start],
                        redact_token(&token[at..]).0
                    ),
                    false,
                );
            }
        }
        let lower_token = token.to_ascii_lowercase();
        if let Some((at, at_len)) = encoded_at(&lower_token) {
            let host = &token[at + at_len..];
            if !token[..at].contains('?')
                && host
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '[')
            {
                if let Some(user_start) = bare_userinfo_start(&token[..at]) {
                    return (
                        format!(
                            "{}[redacted]{}",
                            &token[..user_start],
                            redact_token(&token[at..]).0
                        ),
                        false,
                    );
                }
            }
        }
    }
    // Prefix-glued secret (`passwordSECRET`, `tokenSECRET`,
    // `AuthorizationBearerSECRET`), including as a path/query
    // component or an assignment key (`passwordSECRET=...`
    // would otherwise echo the glued value as the key). The
    // whole token is the credential; a trailing scheme/bare
    // component still chains to the next token.
    if token_has_prefix_glued_secret(token) {
        let last = token
            .rsplit(|c: char| {
                matches!(
                    fold_fullwidth(c),
                    '/' | '\\' | '?' | '&' | ';' | ',' | '=' | ':' | '#' | '@' | '|'
                )
            })
            .next()
            .unwrap_or(token);
        return (
            "[redacted]".into(),
            scheme_word(last) || bare_secret_key(last),
        );
    }
    // key=value / key:value / key%3Dvalue / key%3Avalue, possibly
    // embedded in a path or query segment (`/opt/token=.../app`,
    // `?token=...&x=1`), with an attached quoted key
    // (`{"password":"..."}`). Every separator candidate is
    // tried: `x:password=...` must not stop at the first colon.
    let lower = token.to_ascii_lowercase();
    let mut seps: Vec<(usize, usize)> = Vec::new();
    for (i, c) in token.char_indices() {
        if c == '=' || c == ':' {
            seps.push((i, 1));
        }
    }
    for pat in ["%253d", "%253a", "%3d", "%3a"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(pat) {
            seps.push((from + rel, pat.len()));
            from += rel + pat.len();
        }
    }
    for pat in [":=->", ":->", ":=", "=>", "->", "::", "==", "~>", "=:"] {
        let mut from = 0;
        while let Some(rel) = token[from..].find(pat) {
            seps.push((from + rel, pat.len()));
            from += rel + pat.len();
        }
    }
    // Longest separator first at each position: `password:=Bearer`
    // must consume the compound separator, or the scheme word is
    // swallowed as the value and the credential after it leaks.
    seps.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    for (at, sep_len) in seps {
        // Bound the key candidate before matching: the last
        // structural component, at most 256 chars, with `=`/`:`
        // themselves structural (`x:password=...`,
        // `x=password:...`). Scanning the whole prefix for
        // every separator was quadratic on `a=a=a=...`.
        let key_part = tail_bounded(&token[..at], 256).trim_end_matches([
            '"', '\'', '`', '/', '\\', ';', ',', '&', '?', '#', '[', '(', '{',
        ]);
        let key = key_part
            .rsplit([
                '/', '\\', ';', ',', '&', '?', '#', '[', '(', '{', '"', '\'', '=', ':',
            ])
            .next()
            .unwrap_or(key_part);
        if !secret_key_name(key) {
            continue;
        }
        let mut value_start = at + sep_len;
        // Separator runs (`password:==Bearer`, `password=>=Bearer`)
        // are one compound separator: consuming only the first
        // character leaves `=Bearer` as the value, the scheme
        // chain never fires, and the credential token leaks.
        while value_start < token.len() {
            if matches!(
                token.as_bytes()[value_start],
                b':' | b'=' | b'>' | b'~' | b'|'
            ) {
                value_start += 1;
            } else if token[value_start..].starts_with("->") {
                value_start += 2;
            } else {
                break;
            }
        }
        let value = &token[value_start..];
        // A quoted value runs to its unescaped closing quote:
        // structural delimiters and escaped quotes inside it are
        // value content, never the end of the secret.
        let (raw_value, suffix, quoted_open, quoted) =
            match value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                Some(q) => match unescaped_quote_pos(&value[q.len_utf8()..], q) {
                    Some(end) => {
                        let split = q.len_utf8() + end + q.len_utf8();
                        (&value[..split], &value[split..], false, true)
                    }
                    None => (value, "", true, true),
                },
                None => {
                    let value_len = value
                        .find(['/', '\\', ';', ',', '&', '?', '#', '|', '<', ']', ')', '}'])
                        .unwrap_or(value.len());
                    let (raw, suffix) = value.split_at(value_len);
                    (raw, suffix, false, false)
                }
            };
        if raw_value.is_empty() {
            // `password:` is a bare key: keep the key and
            // redact the next token, rather than minting a
            // marker value (`Authorization: Bearer ...`
            // must keep its scheme word readable).
            if token[at..].starts_with(':') {
                return (token.to_string(), true);
            }
            return (
                format!(
                    "{}[redacted]{}",
                    &token[..value_start],
                    safe_value_suffix(suffix, quoted)
                ),
                true,
            );
        }
        // `Authorization: Bearer` / `key=Basic`: the scheme
        // word is not the secret; the next token is. An
        // unterminated quoted value likewise continues.
        let next_is_secret = scheme_word(raw_value) || quoted_open;
        return (
            format!(
                "{}[redacted]{}",
                &token[..value_start],
                safe_value_suffix(suffix, quoted)
            ),
            next_is_secret,
        );
    }
    // Glued delimiter after a secret segment
    // (`password>SECRET`, `password#SECRET`, `token-SECRET`,
    // `foo_password_SECRET`): any punctuation counts. The
    // remainder is the value unless it is only qualifier
    // vocabulary (`x-api-key`, `token_value` stay bare keys).
    // The key candidate is the last structural component of
    // the bounded tail, so per-delimiter matching stays
    // bounded instead of rescanning the whole prefix.
    for (idx, c) in token.char_indices() {
        let folded = fold_fullwidth(c);
        if idx == 0 || !folded.is_ascii_punctuation() || matches!(folded, '=' | ':') {
            continue;
        }
        let (key, rest) = (&token[..idx], &token[idx + c.len_utf8()..]);
        if rest.is_empty() {
            continue;
        }
        let candidate = tail_bounded(key, 64);
        let candidate = candidate
            .rsplit([
                '/', '\\', ';', ',', '&', '?', '#', '[', '(', '{', '<', '"', '\'', '=', ':', '@',
                '|', '>', ')', ']', '}',
            ])
            .next()
            .unwrap_or(candidate);
        if !secret_key_name(candidate) {
            continue;
        }
        if rest.len() <= 128 {
            let rest_segments = key_segments(rest);
            if !rest_segments.is_empty()
                && rest_segments
                    .iter()
                    .all(|seg| KEY_QUALIFIERS.contains(&seg.as_str()))
            {
                continue;
            }
            // `password#Bearer SECRET`: the scheme/bare word
            // is not the secret; the next token is.
            if bare_secret_key(rest) || scheme_word(rest) {
                return (format!("{key}{c}{rest}"), true);
            }
        }
        return (format!("{key}{c}[redacted]"), false);
    }
    // `BearerSECRET` / `BasicSECRET` glued scheme+credential
    // is covered by the prefix-glued check above.
    if bare_secret_key(token) || scheme_word(token) {
        // Bare `Basic SECRET` / `Digest ...`: the scheme word
        // itself chains to the credential token.
        return (token.to_string(), true);
    }
    (token.to_string(), false)
}

/// Replace secret values in free text with `[redacted]`,
/// preserving whitespace layout. A bare secret key redacts the
/// next token too: `password: hunter2` must not leak `hunter2`,
/// and `Authorization: Basic hunter2` must not leak it either
/// (the scheme word chains the redaction to the real value).
pub(crate) fn redact_secret_tokens(text: &str) -> String {
    // Strip control/format chars BEFORE matching: deleting them
    // after redaction reassembled `pass\u{1}word=...` into a
    // readable `password=...` the redactor never saw. Encoded
    // separators (`\u003d`, `&#61;`) and `key%20value` are
    // normalised for the same reason.
    let mut cleaned: String = text
        .chars()
        .filter(|c| c.is_whitespace() || (!c.is_control() && !crate::is_identity_format_char(*c)))
        .collect();
    cleaned = normalize_separator_escapes(&cleaned);
    // `bearer%20SECRET` / `password%20SECRET`: the encoded space
    // is the key/value separator a downstream decoder would see.
    {
        let lower = cleaned.to_ascii_lowercase();
        let mut out = String::with_capacity(cleaned.len());
        let mut rest = cleaned.as_str();
        let mut rest_lower = lower.as_str();
        while let Some(pos) = rest_lower.find("%20") {
            let before = &rest[..pos];
            // Bound the backward word scan: rescanning the
            // whole prefix per `%20` was quadratic.
            let word = tail_bounded(before, 64)
                .rsplit(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '&' | ';' | ','))
                .next()
                .unwrap_or(before);
            out.push_str(before);
            if secret_key_name(word) || scheme_word(word) {
                out.push(' ');
            } else {
                out.push_str(&rest[pos..pos + 3]);
            }
            rest = &rest[pos + 3..];
            rest_lower = &rest_lower[pos + 3..];
        }
        out.push_str(rest);
        cleaned = out;
    }
    let mut out = String::with_capacity(cleaned.len());
    let mut redact_next = false;
    // Cookie/Set-Cookie values are pair lists: every pair on the
    // line is credential material, not just the first token.
    let mut redact_line_rest = false;
    let mut quote: Option<char> = None;
    let mut rest = cleaned.as_str();
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        let ws = &rest[..ws_len];
        if ws.contains('\n') {
            redact_line_rest = false;
        }
        out.push_str(ws);
        rest = &rest[ws_len..];
        if rest.is_empty() {
            break;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let (token, tail) = rest.split_at(tok_len);
        rest = tail;
        if let Some(q) = quote {
            // Continuation of a quoted secret value; an escaped
            // quote does not close it.
            match unescaped_quote_pos(token, q) {
                Some(end) => {
                    out.push_str("[redacted]");
                    // A tail glued to the closing quote is
                    // secret continuation, not structure.
                    out.push_str(&safe_value_suffix(&token[end + q.len_utf8()..], true));
                    quote = None;
                }
                None => out.push_str("[redacted]"),
            }
            continue;
        }
        if redact_line_rest {
            out.push_str("[redacted]");
            continue;
        }
        if redact_next {
            // A separator spelled as its own token (`password =
            // SECRET`, `password -> SECRET`, `password =: SECRET`,
            // `password %3D SECRET`) is not the value.
            let decoded_sep = if token.len() <= 16 {
                percent_decode_key(token)
            } else {
                String::new()
            };
            if (!token.is_empty()
                && token.len() <= 4
                && token
                    .chars()
                    .all(|c| matches!(c, '=' | ':' | '>' | '~' | '|' | '-')))
                || matches!(decoded_sep.as_str(), "=" | ":")
            {
                out.push_str(token);
                continue;
            }
            // A separator glued to the scheme word
            // (`password =Bearer SECRET`) must still chain:
            // consuming `=Bearer` as the value leaks SECRET.
            let stripped =
                token.trim_start_matches(['=', ':', '>', '~', '|', '\u{ff1d}', '\u{ff1a}']);
            let stripped = stripped.strip_prefix("->").unwrap_or(stripped);
            if stripped.len() < token.len() && (bare_secret_key(stripped) || scheme_word(stripped))
            {
                out.push_str(token);
                continue;
            }
            redact_next = false;
            if bare_secret_key(token) || scheme_word(token) {
                // `Authorization: Basic SECRET`: the scheme word
                // chains to the real credential.
                out.push_str(token);
                redact_next = true;
                continue;
            }
            if let Some(q) = token.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                if unescaped_quote_pos(&token[q.len_utf8()..], q).is_none() {
                    quote = Some(q);
                }
            }
            out.push_str("[redacted]");
            continue;
        }
        let key_word = token
            .split(['=', ':'])
            .next()
            .unwrap_or(token)
            .trim_end_matches([':', '=']);
        // Any key ending in a cookie segment (`Cookie=`,
        // `X-Cookie:`) opens pair-list mode for the line.
        if key_segments(key_word)
            .last()
            .is_some_and(|seg| seg == "cookie")
        {
            redact_line_rest = true;
        }
        // PEM private-key block body is credential material.
        if token == "-----BEGIN" {
            redact_line_rest = true;
        }
        let (replacement, next) = redact_token(token);
        if next {
            // A quoted value opened in this token (after any
            // separator spelling, compound included) and not
            // closed continues into following tokens.
            for q in ['"', '\''] {
                if let Some(open) = token.find(q) {
                    if unescaped_quote_pos(&token[open + q.len_utf8()..], q).is_none() {
                        quote = Some(q);
                    }
                }
            }
        }
        out.push_str(&replacement);
        redact_next = next && quote.is_none() && !redact_line_rest;
    }
    out
}

/// Redact a bounded head of `text` sized for an output that will
/// be capped at `max_chars`: redaction always precedes the cap,
/// and the scan itself stays bounded on hostile input. A
/// construct unterminated at the scan boundary (URL userinfo
/// whose `@` lies past the head, a long JWT segment) is treated
/// as secret-to-end: enlarging the window only moves the leak.
pub fn redact_before_cap(text: &str, max_chars: usize) -> String {
    let budget = max_chars.saturating_mul(4).saturating_add(1024);
    let mut head: String = text.chars().take(budget).collect();
    let truncated = head.chars().count() < text.chars().count();
    if truncated {
        // Tail guard on the final, incomplete token of the
        // scanned head. Two leak shapes:
        //  * Shrinkage: redacting an earlier long secret to
        //    `[redacted]` pulls this token inside the output
        //    cap even though it started past the cap, so a
        //    fragment the cap would have excluded is shown.
        //  * Unterminated construct: URL userinfo whose real
        //    `@` lies past the head (the fragment after an
        //    in-secret `@`/`/` reads as a fake host/path), a
        //    credential-shape fragment, an open quote, or a
        //    value whose bare key/scheme/Cookie/Digest context
        //    sits in the preceding tokens.
        // A final token starting past the cap is dropped (or
        // redacted when secret-shaped): it is incomplete, and
        // only shrinkage could have shown it. A suspicious
        // final token starting inside the cap is redacted to
        // its safe prefix.
        let tail_start = head
            .rfind(char::is_whitespace)
            .map(|i| i + head[i..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let tail = head[tail_start..].to_string();
        if !tail.is_empty() {
            let tail_start_chars = head[..tail_start].chars().count();
            let prefix = &head[..tail_start];
            let line_prefix = prefix.rsplit('\n').next().unwrap_or(prefix);
            let prev_tokens: Vec<&str> = line_prefix.split_whitespace().collect();
            let context_secret = prev_tokens
                .last()
                .is_some_and(|t| bare_secret_key(t) || scheme_word(t))
                || prev_tokens.iter().any(|t| {
                    matches!(
                        t.trim_end_matches([':', '=']).to_ascii_lowercase().as_str(),
                        "cookie" | "set-cookie" | "digest" | "negotiate" | "ntlm"
                    )
                })
                || (line_prefix.matches('"').count() % 2 == 1
                    && prev_tokens.iter().any(|t| secret_key_name(t)));
            let authority = tail
                .find("://")
                .map(|i| i + 3)
                .or_else(|| tail.starts_with("//").then_some(2));
            let url_userinfo = authority.is_some_and(|auth_start| {
                let auth = &tail[auth_start..];
                // Any user/secret separator (or encoded `@`)
                // in the authority segment: the real `@` may
                // lie past the scanned head.
                userinfo_has_secret_sep(auth, false)
                    || encoded_at(&auth.to_ascii_lowercase()).is_some()
            });
            let lower_tail = tail.to_ascii_lowercase();
            let credential_fragment = [
                "eyj",
                "ghp_",
                "gho_",
                "github_pat_",
                "akia",
                "sk-ant-",
                "sk-proj-",
                "xoxb-",
                "xoxp-",
            ]
            .iter()
            .any(|pat| lower_tail.contains(pat))
                || (tail.len() >= 24
                    && tail.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/')
                    })
                    && tail.bytes().any(|b| b.is_ascii_digit())
                    && tail.bytes().any(|b| b.is_ascii_alphabetic()));
            let bare_userinfo = !tail.contains("://")
                && (bare_userinfo_start(&tail).is_some()
                    && (tail.contains('@')
                        || tail.contains('/')
                        || encoded_at(&tail.to_ascii_lowercase()).is_some()));
            let suspicious = context_secret
                || url_userinfo
                || credential_fragment
                || bare_userinfo
                || redact_token(&tail).0 != tail;
            // The final token is incomplete by construction:
            // always drop/redact it, even when it starts
            // inside the cap (a huge token's head is exactly
            // where a glued secret sits).
            let _ = tail_start_chars;
            if true {
                head.truncate(tail_start);
                if suspicious {
                    if let Some(auth_start) = authority.filter(|_| url_userinfo) {
                        head.push_str(&tail[..auth_start]);
                    } else if context_secret || credential_fragment || bare_userinfo {
                        // Whole-token secret: no safe prefix.
                    } else {
                        head.push_str(&redact_token(&tail).0);
                    }
                    if !head.ends_with("[redacted]") {
                        head.push_str("[redacted]");
                    }
                }
            }
        }
    }
    redact_secret_tokens(&head)
}

// ------------------------------------------------------------------ i18n
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Fr,
    De,
    Es,
}
impl Locale {
    pub fn parse(s: &str) -> Option<Locale> {
        // "en", "en-US", "en_US.UTF-8" are locales; "en-", "en-!!"
        // and other garbage are not.
        if s.len() > 32 {
            return None; // length first: never allocate over hostile input
        }
        let lower = s.to_ascii_lowercase();
        let mut parts = lower.split(['-', '_']);
        let lang = parts.next()?;
        if lang.len() != 2 || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        for part in parts {
            // Each suffix part is alphanumerics with single internal
            // '.'/'@' separators: "en-US.", "en-@", "en-US..UTF-8"
            // are garbage suffixes, not locales.
            if part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'@'))
                || !part
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || !part
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                || part.contains("..")
                || part.contains(".@")
                || part.contains("@.")
                || part.contains("@@")
            {
                return None;
            }
        }
        match lang {
            "en" => Some(Locale::En),
            "fr" => Some(Locale::Fr),
            "de" => Some(Locale::De),
            "es" => Some(Locale::Es),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Fr => "fr",
            Locale::De => "de",
            Locale::Es => "es",
        }
    }
    pub fn from_env() -> Locale {
        for k in ["CRABBY_FW_LOCALE", "LANG"] {
            if let Ok(v) = std::env::var(k) {
                if let Some(l) = Locale::parse(&v) {
                    return l;
                }
            }
        }
        Locale::En
    }
}
/// Chrome/status strings. Rule/backend raw text stays untranslated.
pub fn t(locale: Locale, key: &str) -> &'static str {
    let (en, fr, de, es) = match key {
        "title" => ("Firewall", "Pare-feu", "Firewall", "Cortafuegos"),
        "refresh" => ("Refresh", "Actualiser", "Aktualisieren", "Actualizar"),
        "new_rule" => ("New rule", "Nouvelle règle", "Neue Regel", "Nueva regla"),
        "delete_rule" => (
            "Delete rule",
            "Supprimer la règle",
            "Regel löschen",
            "Eliminar regla",
        ),
        "search" => (
            "Search rules",
            "Rechercher des règles",
            "Regeln suchen",
            "Buscar reglas",
        ),
        "allow" => ("Allow", "Autoriser", "Zulassen", "Permitir"),
        "block" => ("Block", "Bloquer", "Blockieren", "Bloquear"),
        "inbound" => ("Inbound", "Entrant", "Eingehend", "Entrante"),
        "outbound" => ("Outbound", "Sortant", "Ausgehend", "Saliente"),
        "home" => ("Home", "Domicile", "Zuhause", "Hogar"),
        "public" => ("Public", "Public", "Öffentlich", "Público"),
        "all" => ("All", "Tous", "Alle", "Todos"),
        "on" => ("On", "Activé", "Ein", "Activado"),
        "off" => ("Off", "Désactivé", "Aus", "Desactivado"),
        "unavailable" => (
            "Firewall unavailable",
            "Pare-feu indisponible",
            "Firewall nicht verfügbar",
            "Cortafuegos no disponible",
        ),
        "no_rules" => (
            "No rules match",
            "Aucune règle",
            "Keine Regeln",
            "Sin reglas",
        ),
        "confirm" => ("Confirm", "Confirmer", "Bestätigen", "Confirmar"),
        "cancel" => ("Cancel", "Annuler", "Abbrechen", "Cancelar"),
        "demo" => (
            "Demo data — changes disabled",
            "Données démo — modifications désactivées",
            "Demodaten — Änderungen deaktiviert",
            "Datos de demostración — cambios desactivados",
        ),
        _ => return key_static(key),
    };
    match locale {
        Locale::En => en,
        Locale::Fr => fr,
        Locale::De => de,
        Locale::Es => es,
    }
}
fn key_static(k: &str) -> &'static str {
    match k {
        _ => "?",
    }
}
pub fn action_label(l: Locale, a: Action) -> &'static str {
    match a {
        Action::Allow => t(l, "allow"),
        Action::Block => t(l, "block"),
        _ => a.label(),
    }
}
pub fn direction_label(l: Locale, d: Direction) -> &'static str {
    match d {
        Direction::Inbound => t(l, "inbound"),
        Direction::Outbound => t(l, "outbound"),
        _ => d.label(),
    }
}
pub fn profile_label(l: Locale, p: Profile) -> &'static str {
    match p {
        Profile::All => t(l, "all"),
        Profile::Home => t(l, "home"),
        Profile::Public => t(l, "public"),
    }
}

// ------------------------------------------------------------ preferences
#[derive(Clone, PartialEq, Eq)]
pub struct Prefs {
    pub theme: String,
    pub profile: Profile,
    pub locale: Locale,
}
impl std::fmt::Debug for Prefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `theme` is a pub field: a constructed value must not
        // dump an unbounded or secret-bearing string into logs.
        // Only the known theme tokens are ever shown.
        let theme = match self.theme.as_str() {
            "light" | "dark" | "glass" => self.theme.as_str(),
            _ => "[redacted]",
        };
        f.debug_struct("Prefs")
            .field("theme", &theme)
            .field("profile", &self.profile)
            .field("locale", &self.locale)
            .finish()
    }
}
impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: "glass".into(),
            profile: Profile::All,
            locale: Locale::En,
        }
    }
}
impl Prefs {
    pub fn to_text(&self) -> String {
        // Only known theme tokens are ever written: a hostile theme
        // string must not inject extra prefs lines (e.g. a second
        // profile=/locale=) into the file.
        let theme = match self.theme.as_str() {
            "light" | "dark" | "glass" => self.theme.as_str(),
            _ => "glass",
        };
        format!(
            "theme={}\nprofile={}\nlocale={}\n",
            theme,
            match self.profile {
                Profile::All => "all",
                Profile::Home => "home",
                Profile::Public => "public",
            },
            self.locale.code()
        )
    }
    pub fn from_text(s: &str) -> Prefs {
        let mut p = Prefs::default();
        // First occurrence wins: a duplicated key later in the file
        // must not silently override the earlier value. Bounded
        // scan with a set: a Vec scan per line is quadratic on a
        // hostile prefs text full of junk keys.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Exact writer grammar (`key=value` LF lines): padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one. The scan is bounded
        // to the same 64 KiB the loader enforces: a hostile text
        // whose first line is megabytes must not be scanned whole
        // looking for a newline.
        let mut limit = s.len().min(64 * 1024);
        while limit > 0 && !s.is_char_boundary(limit) {
            limit -= 1;
        }
        for line in s[..limit].split('\n').take(1024) {
            if let Some((k, v)) = line.split_once('=') {
                // Only a valid value claims the key: an invalid
                // first occurrence (`theme=evil`) must not block a
                // later valid one, while a valid first occurrence
                // still wins over later duplicates.
                let valid = matches!(
                    (k, v),
                    ("theme", "light" | "dark" | "glass")
                        | ("profile", "all" | "home" | "public")
                        | ("locale", "en" | "fr" | "de" | "es")
                );
                if !valid || !seen.insert(k) {
                    continue;
                }
                match (k, v) {
                    ("theme", v @ ("light" | "dark" | "glass")) => p.theme = v.into(),
                    ("profile", "home") => p.profile = Profile::Home,
                    ("profile", "public") => p.profile = Profile::Public,
                    ("profile", "all") => p.profile = Profile::All,
                    // Writer emits Locale::code() only; env
                    // leniency in Locale::parse (case/region/
                    // codeset) must not repair a persisted value.
                    ("locale", "en") => p.locale = Locale::En,
                    ("locale", "fr") => p.locale = Locale::Fr,
                    ("locale", "de") => p.locale = Locale::De,
                    ("locale", "es") => p.locale = Locale::Es,
                    _ => {}
                }
            }
        }
        p
    }
    pub fn path() -> Option<PathBuf> {
        config_file("CRABBY_FW_PREFS", "prefs.txt")
    }
    pub fn load() -> Prefs {
        Self::load_checked().unwrap_or_default()
    }
    /// Load distinguishing absent (defaults) from unreadable/
    /// oversized/symlinked (error the caller must surface and
    /// must not blindly overwrite).
    pub fn load_checked() -> Result<Prefs, String> {
        let Some(path) = Self::path() else {
            return Ok(Prefs::default());
        };
        match read_text_bounded(&path, 64 * 1024) {
            Ok(s) => Ok(Prefs::from_text(&s)),
            Err(e) if e.ends_with(": not found") => Ok(Prefs::default()),
            Err(e) => Err(e),
        }
    }
    /// Atomic save (unique tmp + fsync + rename, 0600 on Unix);
    /// never touches firewall state.
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = Self::path().ok_or("no config directory")?;
        write_atomic(&path, &self.to_text())?;
        Ok(path)
    }
}

/// Config file path: explicit env override must be absolute, and
/// a relative XDG_CONFIG_HOME / HOME is refused (per XDG spec a
/// relative value is invalid and would write relative to cwd).
fn config_file(env_key: &str, name: &str) -> Option<PathBuf> {
    // An explicit override that is relative is an error state
    // (None: callers block/report), never a silent fallthrough
    // to a path the operator did not name. A non-UTF8 absolute
    // override is still a usable path and is honoured.
    if let Some(p) = std::env::var_os(env_key) {
        let p = PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    // Present-but-invalid XDG_CONFIG_HOME (relative/non-UTF8)
    // is an error state, never a silent HOME fallback.
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let xdg = PathBuf::from(xdg);
        if !xdg.is_absolute() {
            return None;
        }
        return Some(xdg.join("crabby-firewall").join(name));
    }
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|h| h.join(".config"))?;
    Some(base.join("crabby-firewall").join(name))
}

/// Where the GUI persists its hash-chained audit log.
pub fn audit_path() -> Option<PathBuf> {
    config_file("CRABBY_FW_AUDIT", "audit.txt")
}

// ------------------------------------------------------- audit persistence
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
/// Strict inverse of [`esc`]: only `\\`/`\t`/`\n`/`\r`
/// decode. A foreign escape (`\q`, trailing backslash) is
/// not an audit line this writer produced; preserving it
/// would let the hash chain verify over text that was
/// never the recorded field, so callers refuse the log.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
/// Strict u64: digits only, no sign, no leading zeros.
fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

pub fn audit_to_text(entries: &[AuditEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            [
                e.seq.to_string(),
                e.unix.to_string(),
                esc(&e.actor),
                esc(&e.action),
                esc(&e.target),
                esc(&e.outcome),
                esc(&e.detail),
                // Hash fields are escaped too: a crafted hash with a
                // tab/newline must not inject extra audit lines.
                esc(&e.prev_hash),
                esc(&e.hash),
            ]
            .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn audit_from_text(s: &str) -> Result<Vec<AuditEntry>, String> {
    Ok(audit_from_text_checkpoint(s)?.0)
}

/// Checkpoint header line: `#checkpoint\t<dropped>\t<anchor_seq>\t<anchor_hash>`
/// recording entries dropped by the retention cap, so a capped log
/// still verifies from its anchor instead of "genesis".
pub fn audit_to_text_checkpoint(
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> String {
    let body = audit_to_text(entries);
    if dropped == 0 && anchor_seq == 0 {
        body
    } else if body.is_empty() {
        format!("#checkpoint\t{dropped}\t{anchor_seq}\t{}", esc(anchor_hash))
    } else {
        format!(
            "#checkpoint\t{dropped}\t{anchor_seq}\t{}\n{body}",
            esc(anchor_hash)
        )
    }
}

pub fn audit_from_text_checkpoint(s: &str) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let mut dropped = 0u64;
    let mut anchor_seq = 0u64;
    let mut anchor_hash = "genesis".to_string();
    let mut out = Vec::new();
    if s.is_empty() {
        return Ok((out, dropped, anchor_seq, anchor_hash));
    }
    // Exact writer grammar: LF-joined lines, no blank padding,
    // no trailing newline, no raw CR anywhere (esc() only ever
    // emits CR escaped). Anything else was not written here.
    for (i, line) in s.split('\n').enumerate() {
        if line.is_empty() || line.contains('\r') {
            return Err(format!("audit line {}: blank or CR line", i + 1));
        }
        if let Some(rest) = line.strip_prefix("#checkpoint\t") {
            if i != 0 {
                return Err("audit checkpoint must be the first line".into());
            }
            // Bounded split: a 16 MiB all-tabs line must not
            // amplify into a Vec of millions of slices first.
            let f: Vec<&str> = rest.splitn(4, '\t').collect();
            if f.len() != 3 {
                return Err("bad audit checkpoint line".into());
            }
            dropped = parse_u64_strict(f[0]).ok_or("bad checkpoint dropped")?;
            anchor_seq = parse_u64_strict(f[1]).ok_or("bad checkpoint anchor seq")?;
            // dropped counts exactly the entries before the anchor;
            // disagreement means the checkpoint was tampered with.
            if dropped != anchor_seq {
                return Err("audit checkpoint dropped/anchor mismatch".into());
            }
            // Raw-length cap before unescaping allocates a copy
            // of a potentially huge anchor field.
            if f[2].len() > 128 {
                return Err("bad checkpoint anchor hash".into());
            }
            anchor_hash = unesc(f[2]).ok_or("non-canonical escape in checkpoint anchor hash")?;
            if anchor_hash.is_empty() || anchor_hash.chars().count() > 128 {
                return Err("bad checkpoint anchor hash".into());
            }
            // A 0/0 checkpoint is genesis: an arbitrary anchor
            // there would re-root the chain at a forged prev_hash.
            if anchor_seq == 0 && anchor_hash != "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            // Conversely "genesis" is only the seq-0 anchor: a
            // checkpoint claiming dropped entries anchored at
            // genesis re-roots the chain at a forged prev_hash.
            if anchor_seq > 0 && anchor_hash == "genesis" {
                return Err("audit checkpoint genesis anchor mismatch".into());
            }
            // Writer alphabet only: genesis or 64 lowercase hex.
            // Tab/newline-bearing anchors escaped in-file but raw
            // in any UI that prints the field (forged lines).
            let anchor_ok = anchor_hash == "genesis"
                || (anchor_hash.len() == 64
                    && anchor_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            if !anchor_ok {
                return Err("bad checkpoint anchor hash".into());
            }
            continue;
        }
        let f: Vec<&str> = line.splitn(10, '\t').collect();
        if f.len() != 9 {
            return Err(format!("audit line {}: {} fields, want 9", i + 1, f.len()));
        }
        if out.len() >= crate::AUDIT_CAP {
            return Err("audit log exceeds entry cap".into());
        }
        // Oversized fields are refused, not silently truncated
        // (truncation would also break the hash chain confusingly).
        let field = |raw: &str| -> Result<String, String> {
            // Raw-length cap before unescaping allocates: an
            // escaped field is at most ~4x the decoded cap.
            if raw.len() > crate::AUDIT_FIELD_CAP * 4 + 16 {
                return Err("audit field exceeds cap".into());
            }
            let v = unesc(raw).ok_or("non-canonical escape in audit field")?;
            if v.chars().count() > crate::AUDIT_FIELD_CAP {
                return Err("audit field exceeds cap".into());
            }
            // esc() only ever emits tab/newline/CR controls (escaped);
            // raw ESC/other controls or identity-format chars are
            // not fields this writer produced.
            if v.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                || crate::has_identity_format_char(&v)
            {
                return Err("audit field contains control/format characters".into());
            }
            Ok(v)
        };
        let hash_field = |raw: &str| -> Result<String, String> {
            if raw.len() > 128 {
                return Err("bad audit hash field".into());
            }
            let v = unesc(raw).ok_or("non-canonical escape in audit hash field")?;
            // Writer alphabet exactly: "genesis" (prev of the
            // first entry) or 64 lowercase hex (SHA-256).
            let hash_ok = v == "genesis"
                || (v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            if !hash_ok {
                return Err(
                    "audit hash field contains characters outside the writer alphabet".into(),
                );
            }
            Ok(v)
        };
        out.push(AuditEntry {
            seq: parse_u64_strict(f[0]).ok_or("bad seq")?,
            unix: parse_u64_strict(f[1]).ok_or("bad unix")?,
            actor: field(f[2])?,
            action: field(f[3])?,
            target: field(f[4])?,
            outcome: field(f[5])?,
            detail: field(f[6])?,
            prev_hash: hash_field(f[7])?,
            hash: hash_field(f[8])?,
        });
    }
    // Checkpoint-only: save refuses it, load must too — a log
    // truncated to its header is not a verified empty history.
    if anchor_seq > 0 && out.is_empty() {
        return Err("audit checkpoint-only log (anchor with no entries); refusing".into());
    }
    Ok((out, dropped, anchor_seq, anchor_hash))
}
/// True when any entry field exceeds the per-field cap. The
/// scan stops one char past the cap: counting every char of a
/// hostile megabyte field first would defeat the bound.
fn audit_field_over_cap(entries: &[AuditEntry]) -> bool {
    entries.iter().any(|e| {
        [
            &e.actor,
            &e.action,
            &e.target,
            &e.outcome,
            &e.detail,
            &e.prev_hash,
            &e.hash,
        ]
        .iter()
        .any(|f| f.chars().take(crate::AUDIT_FIELD_CAP + 1).count() > crate::AUDIT_FIELD_CAP)
    })
}

pub fn save_audit(path: &Path, entries: &[AuditEntry]) -> Result<(), String> {
    save_audit_checkpoint(path, entries, 0, 0, "genesis")
}
pub fn save_audit_checkpoint(
    path: &Path,
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<(), String> {
    // Self-poison guard: the proposed log must survive the exact
    // serialize -> parse -> hash-verify round trip a later load
    // performs, before anything is written. A crafted entry with
    // ESC/bidi/control characters, an oversized field, a broken
    // seq/hash chain, a dropped/anchor mismatch, or an anchor the
    // writer would silently drop must be refused here instead of
    // persisting a log no future run can load (or, worse, one
    // that re-roots the chain). A checkpoint header with no
    // entries at all is likewise refused: it claims dropped
    // history nothing in the file can vouch for.
    if entries.is_empty() && anchor_seq > 0 {
        return Err("refusing to save a checkpoint-only audit log (anchor with no entries)".into());
    }
    // Bound before serializing: a huge in-memory list must be
    // refused without first allocating its full text form.
    if entries.len() > crate::AUDIT_CAP {
        return Err("proposed audit log exceeds the entry cap; not saved".into());
    }
    if audit_field_over_cap(entries) {
        return Err("proposed audit log has an over-cap field; not saved".into());
    }
    let proposed_text = audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash);
    if proposed_text.len() > 16 * 1024 * 1024 {
        return Err("proposed audit log exceeds the loadable size cap; not saved".into());
    }
    let (parsed, parsed_dropped, parsed_anchor_seq, parsed_anchor_hash) =
        verify_audit_text(&proposed_text)
            .map_err(|e| format!("proposed audit log failed verification; not saved: {e}"))?;
    if parsed != entries
        || parsed_dropped != dropped
        || parsed_anchor_seq != anchor_seq
        || parsed_anchor_hash != anchor_hash
    {
        return Err("proposed audit log does not round-trip exactly; not saved".into());
    }
    // No-clobber: never overwrite an existing log that is not an
    // ancestor of the one being saved — two GUI instances, or a
    // stale session, must not silently roll the audit trail back
    // or fork it, even with a longer divergent chain. A corrupt
    // existing log is evidence and is preserved, not replaced.
    // The exact bytes verified here are bound into the write:
    // they are re-read in the pinned directory immediately
    // before the rename, so a log swapped in after verification
    // is refused instead of clobbered (and a log appearing where
    // none existed likewise). Every refusal leaves the existing
    // file byte-for-byte unchanged.
    let existing_raw = match read_text_bounded(path, 16 * 1024 * 1024) {
        Ok(text) => Some(text),
        Err(e) if e.ends_with(": not found") => None,
        Err(e) => {
            return Err(format!(
                "existing audit log not overwritten (it failed verification: {e})"
            ))
        }
    };
    if let Some(raw) = &existing_raw {
        let (existing, _, existing_anchor_seq, existing_anchor_hash) = verify_audit_text(raw)
            .map_err(|e| {
                format!("existing audit log not overwritten (it failed verification: {e})")
            })?;
        // Ancestor check. Each side is an anchor (seq + hash of
        // the last dropped entry, genesis at 0) plus the entries
        // after it. The existing log is an ancestor of the
        // proposed one only when they agree everywhere both have
        // evidence: overlapping entries identical, and each
        // side's anchor hash matching the other side's hash at
        // that seq when the other side covers it.
        let existing_tip = existing
            .last()
            .map(|e| e.seq)
            .unwrap_or(existing_anchor_seq);
        let proposed_tip = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
        if proposed_tip < existing_tip {
            return Err(format!(
                "existing audit log is newer (seq {existing_tip} > {proposed_tip}); not overwritten"
            ));
        }
        if anchor_seq > existing_tip {
            // Checkpoint jump: the proposed anchor claims history
            // past everything the existing log can vouch for, so
            // accepting it would silently discard the existing
            // entries for an unverifiable anchor.
            return Err(format!(
                "proposed audit checkpoint (anchor seq {anchor_seq}) jumps past the existing log (tip seq {existing_tip}); not overwritten"
            ));
        }
        let hash_at = |entries: &[AuditEntry],
                       anchor_seq: u64,
                       anchor_hash: &str,
                       seq: u64|
         -> Option<String> {
            if seq == anchor_seq {
                Some(anchor_hash.to_string())
            } else if seq > anchor_seq {
                usize::try_from(seq - anchor_seq - 1)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .filter(|e| e.seq == seq)
                    .map(|e| e.hash.clone())
            } else {
                None
            }
        };
        if let Some(h) = hash_at(entries, anchor_seq, anchor_hash, existing_anchor_seq) {
            if h != existing_anchor_hash {
                return Err(
                    "existing audit log diverges from the proposed log at its checkpoint; not overwritten"
                        .into(),
                );
            }
        }
        if let Some(h) = hash_at(
            &existing,
            existing_anchor_seq,
            &existing_anchor_hash,
            anchor_seq,
        ) {
            if h != anchor_hash {
                return Err(
                    "proposed audit checkpoint diverges from the existing log; not overwritten"
                        .into(),
                );
            }
        }
        // Overlapping entries must be identical, not merely end
        // at the same tip hash: a longer fork that rewrites an
        // earlier entry is refused even though its tip is newer.
        for e in &existing {
            if e.seq > anchor_seq {
                let proposed = usize::try_from(e.seq - anchor_seq - 1)
                    .ok()
                    .and_then(|i| entries.get(i));
                if let Some(proposed) = proposed {
                    if proposed.seq == e.seq && proposed != e {
                        return Err(format!(
                            "existing audit log diverges from the proposed log at seq {}; not overwritten",
                            e.seq
                        ));
                    }
                }
            }
        }
    }
    let expected = match &existing_raw {
        Some(raw) => Expected::Contents(raw.as_bytes()),
        None => Expected::Absent,
    };
    write_bytes_atomic(path, proposed_text.as_bytes(), 0o600, expected)
}
/// Load and verify the hash chain (seq from 1, prev-hash linkage,
/// recomputed entry hashes): a tampered, reordered, or mid-log-
/// truncated file is refused instead of silently trusted. Tail
/// truncation still needs an externally anchored head hash.
/// Preflight audit persistence BEFORE executing a mutation:
/// parent must exist-or-be-creatable under a trusted (not
/// group/world-writable, no symlinked component) chain, an
/// existing log must verify and be an ancestor of `entries`,
/// and the proposed log must round-trip. Mirrors save checks
/// without writing.
pub fn audit_preflight(
    path: &Path,
    entries: &[AuditEntry],
    dropped: u64,
    anchor_seq: u64,
    anchor_hash: &str,
) -> Result<(), String> {
    // Component/filename length: a >255-byte name passes a
    // not-found read, then save fails ENAMETOOLONG after the
    // mutation. Refuse it in preflight.
    for comp in path.components() {
        if comp.as_os_str().len() > 255 {
            return Err("audit path component exceeds 255 bytes; changes are disabled".into());
        }
    }
    // Parent chain trust (path-based view; fdio re-checks at
    // save time in the pinned directory). A bare file name has
    // the current directory as its parent: skipping the checks
    // for it let a group/world-writable cwd pass preflight and
    // fail only at save, after the mutation.
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let mut cur = PathBuf::new();
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    // macOS canonical prefixes are the one
                    // exception fdio also allows, and only when
                    // the link really points at /private/*: a
                    // planted /tmp link to elsewhere must not
                    // inherit the exception by name alone.
                    #[cfg(target_os = "macos")]
                    if matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && std::fs::read_link(&cur)
                            .map(|t| t.to_str() == Some(&format!("private{}", cur.display())))
                            .unwrap_or(false)
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt as _;
                            if let Ok(target) = std::fs::metadata(&cur) {
                                if target.is_dir()
                                    && !dir_trusted(target.mode(), target.uid(), euid())
                                {
                                    return Err(format!(
                                        "audit parent {} is group/world-writable or owned by another user; changes are disabled",
                                        cur.display()
                                    ));
                                }
                            }
                        }
                        continue;
                    }
                    return Err(format!(
                        "audit parent component {} is a symlink; changes are disabled",
                        cur.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    // Every ancestor, not just the final parent:
                    // a group/world-writable or foreign-owned
                    // ancestor can rename the final parent and
                    // plant a replacement (fdio enforces the
                    // same predicate at save time).
                    if meta.is_dir() && !dir_trusted(meta.mode(), meta.uid(), euid()) {
                        return Err(format!(
                            "audit parent {} is group/world-writable or owned by another user; changes are disabled",
                            cur.display()
                        ));
                    }
                }
            }
        }
        // Writability probe without creating the log: the
        // nearest existing ancestor must be a directory the
        // save can create entries in. That includes the final
        // parent itself when it already exists: a read-only
        // existing parent previously passed preflight and
        // failed only at save, after the mutation executed.
        let mut probe = parent;
        loop {
            match std::fs::metadata(probe) {
                Ok(m) if m.is_dir() => {
                    #[cfg(unix)]
                    {
                        // access(W_OK|X_OK), not mode bits alone:
                        // write without search (0200/0600) cannot
                        // create/rename entries, group class and
                        // ACLs decide real writability, and a
                        // read-only mount fails W_OK. Mode-bit
                        // probing passed all three, so the
                        // mutation ran and the audit save failed.
                        if !unix_access(probe, 0o3) {
                            return Err(format!(
                                "audit parent {} is not writable/searchable; changes are disabled",
                                probe.display()
                            ));
                        }
                        // Every existing ancestor needs search.
                        let mut anc = probe.parent();
                        while let Some(a) = anc {
                            if !a.as_os_str().is_empty()
                                && std::fs::metadata(a).is_ok_and(|am| am.is_dir())
                                && !unix_access(a, 0o1)
                            {
                                return Err(format!(
                                    "audit ancestor {} is not searchable; changes are disabled",
                                    a.display()
                                ));
                            }
                            anc = a.parent();
                        }
                    }
                    break;
                }
                Ok(_) => {
                    return Err(format!(
                        "audit parent {} is not a directory; changes are disabled",
                        probe.display()
                    ))
                }
                Err(_) => match probe.parent() {
                    Some(p) if !p.as_os_str().is_empty() => probe = p,
                    _ if probe != Path::new(".") => probe = Path::new("."),
                    _ => break,
                },
            }
        }
    }
    // Proposed log round-trip (same guard as save).
    if entries.len() > crate::AUDIT_CAP {
        return Err("audit log exceeds the entry cap; changes are disabled".into());
    }
    if entries.is_empty() && anchor_seq > 0 {
        return Err("audit checkpoint-only log; changes are disabled".into());
    }
    // Bound before serializing, as save does: a huge field must
    // be refused without first allocating its full text form.
    if audit_field_over_cap(entries) {
        return Err("audit log has an over-cap field; changes are disabled".into());
    }
    let proposed = audit_to_text_checkpoint(entries, dropped, anchor_seq, anchor_hash);
    if proposed.len() > 16 * 1024 * 1024 {
        return Err("audit log exceeds the loadable size cap; changes are disabled".into());
    }
    let (parsed, p_dropped, p_anchor_seq, p_anchor_hash) = verify_audit_text(&proposed)
        .map_err(|e| format!("audit log would not verify ({e}); changes are disabled"))?;
    if parsed != entries
        || p_dropped != dropped
        || p_anchor_seq != anchor_seq
        || p_anchor_hash != anchor_hash
    {
        return Err("audit log would not round-trip exactly; changes are disabled".into());
    }
    // A read-only existing log: rename-over fails on Windows
    // and a 0400 log is a deliberate no-write state elsewhere;
    // either way the mutation must not run unaudited.
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && meta.permissions().readonly() {
            return Err("existing audit log is read-only; changes are disabled".into());
        }
    }
    // Existing destination must pass save's identity checks
    // (hardlink / group-world access / foreign owner), or the
    // mutation would execute and only then fail to audit.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::MetadataExt as _;
        if meta.is_file()
            && (meta.nlink() > 1
                || meta.mode() & 0o077 != 0
                || (euid() != 0 && meta.uid() != euid()))
        {
            return Err(
                "existing audit log is hardlinked, group/world-accessible, or owned by another user; changes are disabled"
                    .into(),
            );
        }
    }
    // Existing log must verify and not diverge/be newer.
    match read_text_bounded(path, 16 * 1024 * 1024) {
        Ok(raw) => {
            let (existing, _, e_anchor_seq, e_anchor_hash) =
                verify_audit_text(&raw).map_err(|e| {
                    format!("existing audit log does not verify ({e}); changes are disabled")
                })?;
            let existing_tip = existing.last().map(|e| e.seq).unwrap_or(e_anchor_seq);
            let proposed_tip = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
            if existing_tip != proposed_tip
                || e_anchor_seq != anchor_seq
                || e_anchor_hash != anchor_hash
                || existing != entries
            {
                return Err(
                    "audit log on disk diverges from this session (another instance wrote it); changes are disabled until restart"
                        .into(),
                );
            }
            Ok(())
        }
        Err(e) if e.ends_with(": not found") => {
            if entries.is_empty() && anchor_seq == 0 {
                Ok(())
            } else {
                Err("audit log vanished since startup; changes are disabled".into())
            }
        }
        Err(e) => Err(format!(
            "audit log cannot be read ({e}); changes are disabled"
        )),
    }
}

pub fn load_audit(path: &Path) -> Result<Vec<AuditEntry>, String> {
    Ok(load_audit_checkpoint(path)?.0)
}

/// Load + verify, returning (entries, dropped, anchor_seq, anchor_hash).
/// Verification starts from the checkpoint anchor, so a capped log
/// verifies without its dropped prefix.
pub fn load_audit_checkpoint(path: &Path) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    verify_audit_text(&read_text_bounded(path, 16 * 1024 * 1024)?)
}

fn verify_audit_text(text: &str) -> Result<(Vec<AuditEntry>, u64, u64, String), String> {
    let (entries, dropped, anchor_seq, anchor_hash) = audit_from_text_checkpoint(text)?;
    let mut prev = anchor_hash.clone();
    for (i, e) in entries.iter().enumerate() {
        if Some(e.seq)
            != anchor_seq
                .checked_add(i as u64)
                .and_then(|v| v.checked_add(1))
        {
            return Err(format!("audit seq gap at entry {}", e.seq));
        }
        if e.prev_hash != prev {
            return Err(format!("audit chain broken at seq {}", e.seq));
        }
        if crate::audit_hash(e) != e.hash {
            return Err(format!("audit entry seq {} was modified", e.seq));
        }
        prev = e.hash.clone();
    }
    Ok((entries, dropped, anchor_seq, anchor_hash))
}

// ---------------------------------------------------------------- log view
#[derive(Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub action: String,
    pub direction: String,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub proto: Option<String>,
    pub spt: Option<u16>,
    pub dpt: Option<u16>,
    pub raw: String,
}
impl std::fmt::Debug for LogEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fields are pub and `raw` is untrusted log text: Debug
        // must redact secrets and cap every string, never dump
        // a constructed event whole into a log.
        f.debug_struct("LogEvent")
            .field("action", &clean_text(&self.action, 64))
            .field("direction", &clean_text(&self.direction, 64))
            .field("src", &self.src.as_deref().map(|s| clean_text(s, 128)))
            .field("dst", &self.dst.as_deref().map(|s| clean_text(s, 128)))
            .field("proto", &self.proto.as_deref().map(|s| clean_text(s, 64)))
            .field("spt", &self.spt)
            .field("dpt", &self.dpt)
            .field("raw", &clean_text(&self.raw, 256))
            .finish()
    }
}
/// Parse ufw/kernel-style lines (`[UFW BLOCK] IN=... SRC=.. DST=..
/// PROTO=TCP SPT=.. DPT=..`) and plain `BLOCK IN ...` lines. Lines
/// that do not look like firewall log events are skipped, never
/// invented. This reads text only; it does not tail any system log.
pub const MAX_LOG_EVENTS: usize = 100_000;
pub fn parse_log(text: &str) -> Vec<LogEvent> {
    parse_log_detailed(text).0
}

/// Like [`parse_log`], but reports whether the scan was
/// truncated (64 MiB scan budget, event cap, or an over-long
/// line skipped): a truncated scan must not read as a
/// complete count.
pub fn parse_log_detailed(text: &str) -> (Vec<LogEvent>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    // Total scan budget: event/line caps alone let unbounded
    // non-event text be scanned line by line forever.
    let mut scanned: usize = 0;
    for line in text.lines() {
        scanned = scanned.saturating_add(line.len() + 1);
        if scanned > 64 * 1024 * 1024 {
            truncated = true;
            break;
        }
        if out.len() >= MAX_LOG_EVENTS {
            truncated = true;
            break;
        }
        // One hostile line must not be uppercased/scanned whole.
        if line.len() > 16 * 1024 {
            truncated = true;
            continue;
        }
        // Kernel/ufw lines are ASCII-space separated. Tab or
        // Unicode-whitespace spellings are not repaired into
        // fields or verdicts; the line is not evidence.
        if line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let up = line.to_ascii_uppercase();
        // A bracketed `[UFW X]` verdict is authoritative; a stray
        // action word elsewhere in the line must not outrank it.
        // Without a bracket, the first action word decides.
        // Earliest bracket in the line wins: array order would
        // let a later "[UFW BLOCK]" in a comment outrank the
        // real "[UFW ALLOW]" verdict (and vice versa).
        // The bracket verdict must be a whole token: a glued
        // `note[UFW BLOCK]` or `[UFW BLOCK]IN=...` is not a
        // verdict this parser may mint an event from.
        let bracket = ["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"]
            .iter()
            .filter_map(|a| {
                let needle = format!("[UFW {a}]");
                up.match_indices(&needle)
                    .find(|(pos, _)| {
                        (*pos == 0 || up.as_bytes()[pos - 1] == b' ')
                            && up
                                .as_bytes()
                                .get(pos + needle.len())
                                .is_none_or(|b| *b == b' ')
                    })
                    .map(|(pos, _)| (pos, a))
            })
            .min_by_key(|(pos, _)| *pos)
            .map(|(_, a)| a);
        let tokens: Vec<&str> = up.split(' ').filter(|w| !w.is_empty()).collect();
        // Plain shape is `ACTION IN|OUT ...` as whole tokens;
        // that structural pair is also the only prose-free
        // direction evidence a plain line carries. A bracketed
        // verdict gets its direction from IN=/OUT= interface
        // fields only: a stray " IN "/" OUT " in a comment must
        // never fabricate a direction for it.
        let plain = tokens.windows(2).enumerate().find_map(|(idx, w)| {
            (["BLOCK", "ALLOW", "DENY", "LIMIT", "LOG"].contains(&w[0])
                && matches!(w[1], "IN" | "OUT"))
            .then_some((idx, w[0], w[1]))
        });
        let (action, plain_direction, verdict_end) = match bracket {
            Some(a) => {
                // Token index just past `[UFW ACTION]`: fields
                // are only the run after the verdict, so a
                // `note=...` prefix token cannot start (and
                // thereby truncate) the field run, and fields
                // in a trailing comment cannot supply values.
                let closing = format!("{a}]");
                let toks: Vec<&str> = line.split(' ').filter(|w| !w.is_empty()).collect();
                let end = toks
                    .windows(2)
                    .position(|w| {
                        w[0].eq_ignore_ascii_case("[UFW") && w[1].eq_ignore_ascii_case(&closing)
                    })
                    .map(|idx| idx + 2)
                    .unwrap_or(toks.len());
                (Some(*a), None, end)
            }
            None => match plain {
                Some((idx, a, d)) => (Some(a), Some(d), idx + 2),
                None => (None, None, 0),
            },
        };
        let Some(action) = action else { continue };
        // Duplicate fields with different values are conflicting
        // evidence: the field is unknown, never first-wins.
        // Field tokens are only the contiguous KEY=VALUE run
        // immediately after the verdict (bare TCP flag tokens
        // such as DF/SYN, which real kernel lines interleave
        // before PROTO=/SPT=/DPT=, do not break the run):
        // `BLOCK IN note SRC=1.2.3.4` in a comment must not
        // supply direction/source, and a plain verdict with no
        // SRC=/DPT= in its field run is prose, not an event.
        let field_tokens: Vec<&str> = {
            let toks: Vec<&str> = line.split(' ').filter(|w| !w.is_empty()).collect();
            let mut fields = Vec::new();
            for tok in toks.iter().skip(verdict_end) {
                let is_field = tok.split('=').next().is_some_and(|k| {
                    tok.contains('=') && !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphabetic())
                });
                if is_field {
                    fields.push(*tok);
                } else if matches!(
                    tok.to_ascii_uppercase().as_str(),
                    "DF" | "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG" | "ECE" | "CWR"
                ) {
                    continue;
                } else {
                    break;
                }
            }
            fields
        };
        let has_field_token = field_tokens.iter().any(|w| {
            w.get(..4)
                .is_some_and(|h| h.eq_ignore_ascii_case("SRC=") || h.eq_ignore_ascii_case("DPT="))
        });
        if bracket.is_none() && !has_field_token {
            continue;
        }
        let field = |k: &str| -> Option<String> {
            let mut found: Option<String> = None;
            for w in &field_tokens {
                let w = *w;
                // Field keys match case-insensitively (values keep
                // their original case); a lowercase src= must not
                // count as an event with unknown source.
                let v = w
                    .get(..k.len())
                    .filter(|head| head.eq_ignore_ascii_case(k))
                    .map(|_| &w[k.len()..]);
                if let Some(v) = v {
                    // Overlong fields are unknown, never silently
                    // truncated into a fabricated address/value.
                    if v.chars().count() > 128 {
                        return None;
                    }
                    let v: String = v.to_string();
                    match &found {
                        None => found = Some(v),
                        Some(prev) if *prev != v => return None,
                        _ => {}
                    }
                }
            }
            found
        };
        // ufw lines carry both IN= and OUT= (one empty): direction is
        // whichever interface field is non-empty. Both non-empty is
        // conflicting evidence, reported unknown.
        let nonempty = |k: &str| field(k).map(|v| !v.is_empty()).unwrap_or(false);
        let (in_nonempty, out_nonempty) = (nonempty("IN="), nonempty("OUT="));
        // Interface fields, when present at all, are authoritative:
        // a stray " IN " in a comment must not flip an outbound
        // (OUT=eth0) event to inbound.
        // Presence is tracked separately from a known value:
        // duplicate/overlong IN= makes field() unknown, but the
        // token was still there and plain-shape direction must
        // not be fabricated over conflicting interface evidence.
        let has_iface = field_tokens.iter().any(|w| {
            w.get(..3).is_some_and(|h| h.eq_ignore_ascii_case("IN="))
                || w.get(..4).is_some_and(|h| h.eq_ignore_ascii_case("OUT="))
        });
        let direction = if in_nonempty && out_nonempty {
            "unknown"
        } else if in_nonempty {
            "inbound"
        } else if out_nonempty {
            "outbound"
        } else if !has_iface && plain_direction == Some("IN") {
            "inbound"
        } else if !has_iface && plain_direction == Some("OUT") {
            "outbound"
        } else {
            "unknown"
        };
        // Raw is untrusted terminal-bound text: redact secrets
        // first (the line is already bounded to 16 KiB, so the
        // whole line is redacted before any cap can leave half
        // a secret straddling it), then strip control (incl.
        // ESC) and bidi/format characters so a log line cannot
        // inject terminal escapes or disguise itself, and cap
        // it at 1024 bytes on a char boundary.
        let redacted = redact_secret_tokens(line);
        let mut raw = String::new();
        let mut raw_truncated = false;
        for c in redacted.chars() {
            if c.is_control() || crate::is_identity_format_char(c) {
                continue;
            }
            if raw.len() + c.len_utf8() > 1000 {
                raw_truncated = true;
                break;
            }
            raw.push(c);
        }
        if raw_truncated {
            raw.push_str("…[truncated]");
        }
        // Address/proto fields are validated, not copied on
        // trust: a hostname/garbage/empty value is unknown.
        // Normalized spellings: mapped IPv6 collapses to IPv4
        // and proto is uppercased, so downstream string matching
        // cannot miss the same address/protocol in another form.
        let addr = |k: &str| {
            field(k).and_then(|v| {
                v.parse::<std::net::IpAddr>().ok().map(|ip| match ip {
                    std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(v4) => std::net::IpAddr::V4(v4).to_string(),
                        None => ip.to_string(),
                    },
                    v4 => v4.to_string(),
                })
            })
        };
        let proto = field("PROTO=").map(|v| v.to_ascii_uppercase()).filter(|v| {
            matches!(
                v.as_str(),
                "TCP" | "UDP" | "ICMP" | "ICMPV6" | "IGMP" | "GRE" | "ESP" | "AH"
            )
        });
        out.push(LogEvent {
            action: action.to_string(),
            direction: direction.into(),
            src: addr("SRC="),
            dst: addr("DST="),
            proto,
            spt: field("SPT=").and_then(|v| parse_log_port(&v)),
            dpt: field("DPT=").and_then(|v| parse_log_port(&v)),
            raw,
        });
    }
    (out, truncated)
}
fn parse_log_port(v: &str) -> Option<u16> {
    if v.is_empty()
        || v.len() > 5
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    // Port 0 is not a real port (same rule as strict_port).
    v.parse::<u16>().ok().filter(|p| *p > 0)
}

pub fn log_summary(events: &[LogEvent]) -> String {
    // Without the detailed scan flag, a set at the event cap
    // may have been truncated, so it is reported as capped.
    log_summary_detailed(events, events.len() >= MAX_LOG_EVENTS)
}

pub fn log_summary_detailed(events: &[LogEvent], truncated: bool) -> String {
    let blocked = events
        .iter()
        .filter(|e| e.action == "BLOCK" || e.action == "DENY")
        .count();
    // The detailed flag is authoritative: a complete scan that
    // happened to land exactly on the event cap is an exact
    // count, not "at least".
    if truncated {
        format!(
            "at least {} events (capped), {} blocked/denied in shown set",
            events.len(),
            blocked
        )
    } else {
        format!("{} events, {} blocked/denied", events.len(), blocked)
    }
}

// ------------------------------------------------------------- a11y model
#[derive(Clone, PartialEq, Eq)]
pub struct A11yNode {
    pub role: &'static str,
    pub label: String,
    pub state: String,
}
impl std::fmt::Debug for A11yNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Label/state carry untrusted rule/warning text: redact
        // and cap in Debug, as in the rendered tree.
        f.debug_struct("A11yNode")
            .field("role", &self.role)
            .field("label", &clean_text(&self.label, 256))
            .field("state", &clean_text(&self.state, 256))
            .finish()
    }
}
/// Semantic tree a screen-reader bridge can consume; labels include
/// action/direction/target/profile so rows are not colour-only.
pub fn a11y_tree(snap: &Snapshot, locale: Locale, selected: Option<&str>) -> Vec<A11yNode> {
    // Delete is enabled only for a selection that resolves to
    // exactly one rule in a live (non-demo) snapshot: a stale
    // or duplicate id is ambiguous, and demo rules are not
    // deletable even when the detail line does not say so.
    let demo = snap.status.detail.starts_with("Demo data")
        || snap.rules.iter().any(|r| r.id.starts_with("demo:"));
    let selected_unique =
        selected.is_some_and(|id| snap.rules.iter().filter(|r| r.id == id).take(2).count() == 1);
    let mut v = vec![
        A11yNode {
            role: "heading",
            label: t(locale, "title").into(),
            state: snap.status.headline(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "refresh").into(),
            state: String::new(),
        },
        A11yNode {
            role: "searchbox",
            label: t(locale, "search").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "new_rule").into(),
            state: String::new(),
        },
        A11yNode {
            role: "button",
            label: t(locale, "delete_rule").into(),
            state: if selected_unique && snap.status.available && !demo {
                "enabled".into()
            } else {
                "disabled".into()
            },
        },
    ];
    if demo {
        v.push(A11yNode {
            role: "alert",
            label: t(locale, "demo").into(),
            state: String::new(),
        });
    }
    for w in snap.warnings.iter().take(20) {
        v.push(A11yNode {
            role: "alert",
            label: clean_text(w, 300),
            state: "warning".into(),
        });
    }
    if snap.warnings.len() > 20 {
        v.push(A11yNode {
            role: "alert",
            label: format!("{} more warnings not shown", snap.warnings.len() - 20),
            state: "truncated".into(),
        });
    }
    if !snap.status.available {
        v.push(A11yNode {
            role: "alert",
            label: t(locale, "unavailable").into(),
            state: clean_text(&snap.status.detail, 300),
        });
    }
    for r in snap.rules.iter().take(crate::analysis::MAX_ANALYZE_RULES) {
        v.push(A11yNode {
            role: "row",
            label: rule_a11y_label(r, locale),
            state: format!(
                "{}{}",
                if selected_unique && Some(r.id.as_str()) == selected {
                    "selected, "
                } else {
                    ""
                },
                if r.enabled { "enabled" } else { "disabled" }
            ),
        });
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        v.push(A11yNode {
            role: "alert",
            label: format!(
                "showing {} of {} rules",
                crate::analysis::MAX_ANALYZE_RULES,
                snap.rules.len()
            ),
            state: "truncated".into(),
        });
    }
    v
}
pub fn rule_a11y_label(r: &Rule, locale: Locale) -> String {
    // Clean each untrusted component BEFORE formatting: the
    // previous form allocated the full name + target label
    // (an unbounded app path) and only then capped it.
    let target = if let Some(app) = &r.app {
        clean_text(app, 256)
    } else {
        match r.ports {
            Some((a, b)) if a == b => format!("port {a}/{}", r.protocol.label()),
            Some((a, b)) => format!("ports {a}-{b}/{}", r.protocol.label()),
            None => match &r.remote {
                Some(remote) => clean_text(remote, 128),
                None => "any".to_string(),
            },
        }
    };
    clean_text(
        &format!(
            "{}: {} {} {}, profile {}",
            clean_text(&r.name, 256),
            action_label(locale, r.action),
            direction_label(locale, r.direction),
            target,
            profile_label(locale, r.profile)
        ),
        512,
    )
}
pub fn announcement(snap: &Snapshot, locale: Locale) -> String {
    if !snap.status.available {
        return format!(
            "{}: {}",
            t(locale, "unavailable"),
            clean_text(&snap.status.detail, 300)
        );
    }
    format!("{}; {} rules", snap.status.headline(), snap.rules.len())
}

// ------------------------------------------------------ agent read helpers
/// Local JSON string escape (lib's is private): quotes,
/// backslash and controls can never break out of the string.
fn json_escape_local(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || crate::is_identity_format_char(c) => {
                if (c as u32) <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                } else {
                    let v = c as u32 - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ))
                }
            }
            c => out.push(c),
        }
    }
    out
}
pub fn health_json(snap: &Snapshot) -> String {
    // Enabled counts only: a disabled Allow is not exposure, and
    // counting it as allow made partial/off rulesets read clean.
    // Warnings count and capture time ride along so staleness /
    // partial reads are visible to automation.
    let enabled = snap.rules.iter().filter(|r| r.enabled).count();
    let allow = snap
        .rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Allow)
        .count();
    let block = snap
        .rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Block)
        .count();
    let other = enabled - allow - block;
    let demo = snap.status.detail.starts_with("Demo data")
        || snap.rules.iter().any(|r| r.id.starts_with("demo:"));
    // Partial is not warnings-only: an unavailable backend, an
    // unknown enabled state, or a rule list past the analysis
    // cap is partial evidence even with no warnings attached.
    let partial = !snap.status.available
        || !snap.warnings.is_empty()
        || snap.status.enabled.is_none()
        || snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES;
    format!("{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"demo\":{},\"partial\":{},\"rules\":{},\"enabled_rules\":{},\"allow\":{},\"block\":{},\"other\":{},\"warnings\":{},\"captured_at\":{},\"privileged\":{}}}",
        json_escape_local(snap.status.backend.label()), snap.status.available,
        snap.status.enabled.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
        demo, partial, snap.rules.len(), enabled, allow, block, other, snap.warnings.len(),
        snap.captured_at, snap.status.privileged)
}

/// Redact, then sanitize+cap untrusted text for analysis/a11y
/// output (same discipline as finding messages): newline/ESC/
/// bidi in backend text must not forge lines or terminal
/// escapes, and a secret must not survive merely because the
/// cap cut it in half (redaction precedes the cap).
fn clean_text(s: &str, max_chars: usize) -> String {
    crate::sanitize_untrusted(&redact_before_cap(s, max_chars), max_chars)
}
/// Exposure warnings across the whole set (pure analysis).
pub fn analyze(snap: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    // Parser warnings and unknown enabled state are findings, not
    // a clean bill: a partial/conflicting ruleset must not analyse
    // as empty.
    for w in snap.warnings.iter().take(64) {
        out.push(clean_text(w, 300));
    }
    if snap.warnings.len() > 64 {
        out.push(format!(
            "…[truncated: showing 64 of {} warnings]",
            snap.warnings.len()
        ));
    }
    if snap.status.available && snap.status.enabled.is_none() {
        out.push("firewall enabled state is unknown; rules may not be enforced".into());
    }
    if snap.status.available && snap.status.enabled == Some(false) {
        if snap.rules.is_empty() {
            out.push("firewall is OFF and no rules are configured".into());
        } else {
            out.push("firewall is OFF while rules exist; rules are not being enforced".into());
        }
    }
    // Fail-open default: with a default-allow inbound policy,
    // every packet no Block rule matches is accepted, however
    // careful the rule list looks. This was previously
    // invisible to analysis (only the OFF state was flagged).
    // An unknown default (None) is not flagged here: several
    // backends do not report one, and unknown enabled state is
    // already reported above.
    if snap.status.available
        && snap.status.enabled != Some(false)
        && snap.status.default_inbound == Some(crate::Action::Allow)
    {
        out.push(
            "default inbound policy is Allow: inbound traffic that no Block rule \
             matches is accepted (fail-open); consider a default Block policy"
                .into(),
        );
    }
    if !snap.status.available {
        out.push(format!(
            "backend unavailable: {}",
            clean_text(&snap.status.detail, 300)
        ));
    }
    let mut rule_warnings = 0usize;
    let mut rule_warnings_total = 0usize;
    for r in snap.rules.iter().take(crate::analysis::MAX_ANALYZE_RULES) {
        if !r.enabled {
            continue; // disabled rules expose nothing
        }
        for w in r.warnings() {
            rule_warnings_total += 1;
            if rule_warnings < 64 {
                rule_warnings += 1;
                out.push(format!(
                    "{}: {}",
                    clean_text(&r.name, 128),
                    clean_text(&w, 300)
                ));
            }
        }
    }
    if rule_warnings_total > rule_warnings {
        out.push(format!(
            "…[truncated: showing {rule_warnings} of {rule_warnings_total} rule warnings]"
        ));
    }
    // Duplicate/shadowed/conflicting rules are exposure-relevant:
    // analysis must not report a clean set while they exist.
    // Findings are capped like every other section, with the
    // total stated, and carry rule indices: duplicate rule
    // names would otherwise make a finding ambiguous.
    let findings = crate::analysis::analyze_rules(&snap.rules);
    for f in findings.iter().take(64) {
        out.push(format!(
            "{}: rule {} (earlier rule {}): {}",
            f.kind.label(),
            f.later,
            f.earlier,
            clean_text(&f.message, 512)
        ));
    }
    if findings.len() > 64 {
        out.push(format!(
            "…[truncated: showing 64 of {} duplicate/shadow/conflict findings]",
            findings.len()
        ));
    }
    if snap.rules.len() > crate::analysis::MAX_ANALYZE_RULES {
        out.push(format!(
            "only the first {} of {} rules were analysed for exposure warnings and duplicates/conflicts",
            crate::analysis::MAX_ANALYZE_RULES,
            snap.rules.len()
        ));
    }
    out
}
/// One exported text field: secrets redacted BEFORE the cap
/// (a cap-first export could leave half a secret that
/// straddles it), then sanitized/capped to the same limits
/// `rule_to_json`/`snapshot_to_json` apply. The bool reports
/// whether the exported text differs from the source, so the
/// export can say so instead of silently presenting a
/// truncated app path as the rule's real target.
fn export_text(s: &str, cap: usize) -> (String, bool) {
    let out = crate::sanitize_untrusted(&redact_before_cap(s, cap), cap);
    let altered = out != s;
    (out, altered)
}

pub fn export_rules_json(snap: &Snapshot) -> String {
    // Same grammar and count caps as `snapshot_to_json`, but
    // every text field is redacted before it is capped and any
    // field the export had to truncate/sanitize/redact is
    // counted in a warning: an exported rule whose app path
    // was silently shortened would otherwise import back as a
    // different rule with no sign anything changed.
    let mut altered_rules = 0usize;
    let rules: Vec<String> = snap
        .rules
        .iter()
        .take(crate::MAX_PARSE_RULES)
        .map(|r| {
            let (id, a1) = export_text(&r.id, 512);
            let (name, a2) = export_text(&r.name, 512);
            let (app, a3) = match &r.app {
                Some(app) => {
                    let (text, altered) = export_text(app, 512);
                    (Some(text), altered)
                }
                None => (None, false),
            };
            let (remote, a4) = match &r.remote {
                Some(remote) => {
                    let (text, altered) = export_text(remote, 128);
                    (Some(text), altered)
                }
                None => (None, false),
            };
            if a1 || a2 || a3 || a4 {
                altered_rules += 1;
            }
            crate::rule_to_json(&Rule {
                id,
                name,
                enabled: r.enabled,
                action: r.action,
                direction: r.direction,
                protocol: r.protocol,
                ports: r.ports,
                app,
                remote,
                profile: r.profile,
                backend: r.backend,
                handle: r.handle,
                number: r.number,
                raw: String::new(),
            })
        })
        .collect();
    let mut altered_text = 0usize;
    let mut warnings: Vec<String> = snap
        .warnings
        .iter()
        .take(crate::MAX_PARSE_WARNINGS)
        .map(|w| {
            let (text, altered) = export_text(w, 512);
            if altered {
                altered_text += 1;
            }
            format!("\"{}\"", json_escape_local(&text))
        })
        .collect();
    let (detail, detail_altered) = export_text(&snap.status.detail, 512);
    if detail_altered {
        altered_text += 1;
    }
    if snap.rules.len() > crate::MAX_PARSE_RULES || snap.warnings.len() > crate::MAX_PARSE_WARNINGS
    {
        warnings.push(format!(
            "\"truncated: showing {} of {} rules, {} of {} warnings\"",
            rules.len(),
            snap.rules.len(),
            snap.warnings.len().min(crate::MAX_PARSE_WARNINGS),
            snap.warnings.len()
        ));
    }
    if altered_rules > 0 || altered_text > 0 {
        warnings.push(format!(
            "\"export fields truncated/sanitized/redacted: {altered_rules} rules and {altered_text} warning/detail texts affected; exported text is not exact\""
        ));
    }
    format!(
        "{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"profile\":\"{}\",\"detail\":\"{}\",\"privileged\":{},\"captured_at\":{},\"default_inbound\":{},\"default_outbound\":{},\"warnings\":[{}],\"rules\":[{}]}}",
        snap.status.backend.label(),
        snap.status.available,
        match snap.status.enabled {
            Some(b) => b.to_string(),
            None => "null".into(),
        },
        snap.status.profile.label(),
        json_escape_local(&detail),
        snap.status.privileged,
        snap.captured_at,
        snap.status
            .default_inbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        snap.status
            .default_outbound
            .map(|a| format!("\"{}\"", a.label()))
            .unwrap_or_else(|| "null".into()),
        warnings.join(","),
        rules.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_snapshot, Backend, Protocol};
    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: "dark".into(),
            profile: Profile::Public,
            locale: Locale::Fr,
        };
        assert_eq!(Prefs::from_text(&p.to_text()), p);
        assert_eq!(
            Prefs::from_text("junk\ntheme=evil\nlocale=xx"),
            Prefs::default()
        );
    }
    #[test]
    fn i18n_labels() {
        assert_eq!(t(Locale::Fr, "new_rule"), "Nouvelle règle");
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
        assert_eq!(Locale::parse("xx"), None);
    }
    #[test]
    fn log_parse_ufw_and_skip_junk() {
        let ev = parse_log("Jan 1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1111 DPT=22\nhello world\nrandom BLOCK party\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].dpt, Some(22));
        assert_eq!(ev[0].direction, "inbound");
        assert!(log_summary(&ev).contains("1 blocked"));
    }
    #[test]
    fn proof48_log_earliest_bracket_interface_and_port_zero() {
        // Earliest bracket verdict wins, not BLOCK-first array order.
        let ev =
            parse_log("[UFW ALLOW] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 DPT=22 note [UFW BLOCK]\n");
        assert_eq!(ev[0].action, "ALLOW");
        // Interface fields are authoritative over a stray " IN " word.
        let ev =
            parse_log("[UFW BLOCK] IN= OUT=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=0 seen IN comment\n");
        assert_eq!(ev[0].direction, "outbound");
        assert_eq!(ev[0].dpt, None, "port 0 is not a real port");
        // Lowercase field keys still carry their values.
        let ev = parse_log("[UFW BLOCK] in=eth0 out= src=1.1.1.1 dst=2.2.2.2 dpt=443\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        assert_eq!(ev[0].dpt, Some(443));
        assert_eq!(ev[0].direction, "inbound");
    }

    #[test]
    fn a11y_and_health_demo() {
        let snap = demo_snapshot();
        let tree = a11y_tree(&snap, Locale::Es, snap.rules.first().map(|r| r.id.as_str()));
        assert!(tree
            .iter()
            .any(|n| n.role == "row" && n.state.starts_with("selected")));
        assert!(health_json(&snap).contains("\"rules\":"));
        assert!(export_rules_json(&snap).contains("rules"));
        let _ = analyze(&snap);
    }
    #[test]
    fn log_parse_outbound_and_caps() {
        // Real ufw outbound shape: IN= present but empty.
        let ev = parse_log(
            "[UFW BLOCK] IN= OUT=eth0 SRC=10.0.0.2 DST=8.8.8.8 PROTO=UDP SPT=5353 DPT=53\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "outbound");
        let many =
            "[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n".repeat(MAX_LOG_EVENTS + 5);
        assert_eq!(parse_log(&many).len(), MAX_LOG_EVENTS);
        let long = format!("[UFW BLOCK] IN=eth0 SRC=1.1.1.1 {}", "x".repeat(5000));
        assert!(parse_log(&long)[0].raw.len() <= 1024);
    }
    #[test]
    fn audit_load_verifies_chain_and_atomic_write() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let mut e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ry".into(),
            prev_hash: "genesis".into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit(&path, &[e.clone()]).unwrap();
        assert_eq!(load_audit(&path).unwrap(), vec![e.clone()]);
        // Tamper with the detail: chain verification must refuse.
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("x\\ry", "forged");
        std::fs::write(&path, text).unwrap();
        assert!(load_audit(&path).unwrap_err().contains("modified"));
        // Bounded read refuses oversized files by name.
        assert!(read_text_bounded(&path, 4).unwrap_err().contains("exceeds"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn audit_text_roundtrip() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a\tb".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x\ny".into(),
            prev_hash: "genesis".into(),
            hash: "a".repeat(64),
        };
        assert_eq!(
            audit_from_text(&audit_to_text(&[e.clone()])).unwrap(),
            vec![e]
        );
        assert!(audit_from_text("1\t2").is_err());
    }
    #[test]
    fn rule_label_not_colour_only() {
        let r = Rule::new_port(
            "ssh",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::Home,
            Backend::Ufw,
        );
        assert!(rule_a11y_label(&r, Locale::En).contains("Allow Inbound port 22"));
    }

    #[test]
    fn read_text_bounded_refuses_symlink_fifo_and_cap_overflow() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("real.txt"), "hello").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.join("real.txt"), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        assert_eq!(
            read_text_bounded(&dir.join("real.txt"), u64::MAX).unwrap(),
            "hello"
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("real.txt"), dir.join("link.txt")).unwrap();
            assert!(read_text_bounded(&dir.join("link.txt"), 1024).is_err());
            let fifo = dir.join("fifo");
            if std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                assert!(read_text_bounded(&fifo, 1024).is_err());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn prefs_to_text_cannot_inject_lines() {
        let p = Prefs {
            theme: "glass\nprofile=public\nlocale=fr".into(),
            ..Prefs::default()
        };
        let text = p.to_text();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(Prefs::from_text(&text).profile, Profile::All);
    }
    #[test]
    fn audit_checkpoint_roundtrip_verifies_from_anchor() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-ckpt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let anchor = "b".repeat(64);
        let mut e = AuditEntry {
            seq: 10,
            unix: 42,
            actor: "a".into(),
            action: "firewall.status".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "x".into(),
            prev_hash: anchor.clone(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        save_audit_checkpoint(&path, &[e.clone()], 9, 9, &anchor).unwrap();
        let (entries, dropped, anchor_seq, anchor_hash) = load_audit_checkpoint(&path).unwrap();
        assert_eq!(entries, vec![e]);
        assert_eq!(
            (dropped, anchor_seq, anchor_hash.as_str()),
            (9, 9, anchor.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_audit_hash_injection_and_checkpoint() {
        let e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "genesis\tx".into(),
            hash: "abc\n1\tforged".into(),
        };
        let text = audit_to_text(&[e.clone()]);
        assert_eq!(text.lines().count(), 1, "{text:?}");
        // Hash fields outside the writer alphabet are refused
        // on load even though esc() kept them on one line.
        assert!(audit_from_text(&text).is_err());
        let ck = audit_to_text_checkpoint(&[], 9, 9, "anchor\nforged");
        assert_eq!(ck.lines().count(), 1, "{ck:?}");
        assert!(audit_from_text_checkpoint(&ck).is_err());
        // dropped/anchor disagreement is tampering, not a valid checkpoint.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t9\tanchorhash").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t0\tanchorhash").is_err());
    }
    #[test]
    fn hostile_prefs_duplicates_locale_and_analyze_findings() {
        let p = Prefs::from_text("profile=public\nprofile=home\ntheme=dark\ntheme=light\n");
        assert_eq!(
            p.profile,
            Profile::Public,
            "duplicate prefs key silently overwrote"
        );
        assert_eq!(p.theme, "dark");
        assert_eq!(Locale::parse("en-"), None);
        assert_eq!(Locale::parse("en-!!"), None);
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        let mut snap = demo_snapshot();
        let mut dup = snap.rules[1].clone();
        dup.id = "demo:dup".into();
        dup.name = "Web server copy".into();
        snap.rules.push(dup);
        assert!(
            analyze(&snap)
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("duplicate")
                    || w.to_ascii_lowercase().contains("covered")),
            "{:?}",
            analyze(&snap)
        );
    }
    #[test]
    fn proof16_log_conflicts_and_prefs_scan_cap() {
        // Bracket verdict wins over a stray action word; duplicate
        // conflicting fields and both-directions are unknown.
        let ev = parse_log("[UFW ALLOW] IN=eth0 OUT=eth1 SRC=1.1.1.1 SRC=2.2.2.2 DST=3.3.3.3 PROTO=TCP DPT=22 DPT=443 BLOCK\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].action, "ALLOW", "{ev:?}");
        assert_eq!(ev[0].direction, "unknown");
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dpt, None);
        assert_eq!(ev[0].dst.as_deref(), Some("3.3.3.3"));
        // Prefs scan is bounded: keys after the cap are not applied.
        let mut text = String::new();
        for i in 0..2000 {
            text.push_str(&format!("junk{i}=x\n"));
        }
        text.push_str("theme=dark\nprofile=public\n");
        let p = Prefs::from_text(&text);
        assert_eq!(p.theme, "glass");
        assert_eq!(p.profile, Profile::All);
    }

    #[test]
    fn proof32_audit_noncanonical_escapes_refuse() {
        // \q / trailing backslash are not escapes esc() emits;
        // preserving them lets a foreign audit line verify
        // against a hash computed over rewritten text.
        for bad in [
            "1\t1\ta\\qctor\tact\ttgt\tok\tdet\tgenesis\th1",
            "1\t1\tactor\\\tact\ttgt\tok\tdet\tgenesis\th1",
            "#checkpoint\t0\t0\tgen\\qesis",
        ] {
            assert!(audit_from_text_checkpoint(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_locale_garbage_suffix_refused() {
        for bad in ["en-US.", "en-.", "en-@", "en-US..UTF-8", "en-US@", "en-.US"] {
            assert_eq!(Locale::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Locale::parse("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(Locale::parse("de-DE"), Some(Locale::De));
    }

    #[test]
    fn proof74_audit_checkpoint_genesis_anchor_not_forgeable() {
        // A 0/0 checkpoint is genesis; an arbitrary anchor hash
        // there must not re-root the chain at a forged prev_hash.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tforged").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        // Raw control/format chars are not fields esc() produced.
        assert!(audit_from_text("1\t1\ta\u{1b}ctor\tact\ttgt\tok\tdet\tgenesis\th1").is_err());
        assert!(audit_from_text("1\t1\tactor\tact\ttgt\tok\tdet\u{202e}\tgenesis\th1").is_err());
    }

    #[test]
    fn proof74_log_fields_validated_not_truncated() {
        let ev = parse_log(
            "[UFW BLOCK] IN=eth0 OUT= SRC=999.1.1.1 DST=evil.example PROTO=BANANA SPT=1111 DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src, None, "invalid src kept: {ev:?}");
        assert_eq!(ev[0].dst, None, "hostname dst kept: {ev:?}");
        assert_eq!(ev[0].proto, None, "garbage proto kept: {ev:?}");
        assert_eq!(ev[0].dpt, Some(22));
        // Empty and overlong fields are unknown, never Some("")
        // or a silently truncated fabricated address.
        let long = "1".repeat(200);
        let ev = parse_log(&format!(
            "[UFW BLOCK] IN=eth0 SRC= DST={long} PROTO=TCP DPT=22\n"
        ));
        assert_eq!(ev[0].src, None);
        assert_eq!(ev[0].dst, None);
        let ev = parse_log("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
    }
}

#[cfg(test)]
mod proof138_tests {
    use super::*;

    #[test]
    fn proof138_prefs_exact_writer_grammar() {
        // Writer emits exactly `key=value` LF lines; padded,
        // tabbed, NBSP or CRLF spellings are not repaired into
        // settings, and a non-canonical line does not claim the
        // key against a later canonical one.
        for bad in [
            "theme =dark\n",
            "theme= dark\n",
            "theme=dark \n",
            " theme=dark\n",
            "\ttheme=dark\n",
            "theme=\u{a0}dark\n",
            "theme=dark\r\n",
            "profile= public\n",
            "locale= fr\n",
        ] {
            assert_eq!(Prefs::from_text(bad), Prefs::default(), "{bad:?}");
        }
        let p = Prefs::from_text("theme =light\ntheme=dark\nprofile=public\nlocale=fr\n");
        assert_eq!(p.theme, "dark");
        assert_eq!(p.profile, Profile::Public);
        assert_eq!(p.locale, Locale::Fr);
        // Canonical duplicate still first-wins.
        assert_eq!(Prefs::from_text("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn proof138_audit_exact_lines_and_hash_fields() {
        let good = format!(
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\t{}",
            "a".repeat(64)
        );
        assert!(audit_from_text(&good).is_ok());
        for bad in [
            format!("\n{good}"),
            format!("{good}\n"),
            format!("{good}\n\n"),
            format!("   \n{good}"),
            format!("\u{a0}\n{good}"),
            format!("{good}\r"),
            "1\t1\tactor\tact\ttgt\tok\tdet\rx\tgenesis\th1".to_string(),
            // Hash fields get the same control/format refusal as
            // every other field and the checkpoint anchor.
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{1b}1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgen\u{202e}esis\th1".to_string(),
            "1\t1\tactor\tact\ttgt\tok\tdet\tgenesis\th\u{13430}".to_string(),
            format!("\n#checkpoint\t0\t0\tgenesis"),
        ] {
            assert!(audit_from_text_checkpoint(&bad).is_err(), "{bad:?}");
        }
        assert!(audit_from_text_checkpoint("").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
    }

    #[test]
    fn proof138_log_token_boundaries_ascii_space_only() {
        // Bracket verdict must be a whole token, fields are
        // ASCII-space tokens: glued/Unicode-whitespace spellings
        // mint no event and no field values.
        for bad in [
            "note[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "[UFW BLOCK]\tIN=eth0\tSRC=1.1.1.1\tDST=2.2.2.2\tDPT=22\n",
            "[UFW BLOCK] IN=eth0\u{a0}SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "BLOCK\tIN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n",
            "random BLOCK party SRC=1.1.1.1\n",
        ] {
            assert!(parse_log(bad).is_empty(), "{bad:?} -> {:?}", parse_log(bad));
        }
        // Canonical ufw and plain shapes still parse.
        let ev = parse_log(
            "Jan  1 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.1.1.1 DST=2.2.2.2 PROTO=TCP DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].src.as_deref(), Some("1.1.1.1"));
        let ev = parse_log("BLOCK IN SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "inbound");
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_prefs_locale_exact_writer_code_only() {
        // to_text emits Locale::code() only (en/fr/de/es);
        // Locale::parse env leniency (case, region, codeset)
        // must not repair a persisted prefs value.
        assert_eq!(Prefs::from_text("locale=fr\n").locale, Locale::Fr);
        for bad in [
            "locale=FR\n",
            "locale=fr-FR\n",
            "locale=fr_FR.UTF-8\n",
            "locale=fr@euro\n",
        ] {
            assert_eq!(Prefs::from_text(bad).locale, Locale::En, "{bad:?}");
        }
    }

    #[test]
    fn proof158_audit_checkpoint_genesis_anchor_only_at_zero() {
        // "genesis" is the seq-0 anchor; a checkpoint claiming
        // dropped entries anchored at genesis re-roots the
        // chain at a forged prev_hash for seq anchor+1.
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tgenesis").is_err());
        // Checkpoint-only (anchor, no entries) is refused.
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tanchorhash").is_err());
    }

    #[test]
    fn resume1_audit_save_never_clobbers_newer_corrupt_or_symlink() {
        let dir = std::env::temp_dir().join(format!("crabby-fw-noclobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("audit.txt");
        let mk = |seq: u64, prev: &str| {
            let mut e = AuditEntry {
                seq,
                unix: 42,
                actor: "a".into(),
                action: "x".into(),
                target: "-".into(),
                outcome: "read".into(),
                detail: "d".into(),
                prev_hash: prev.into(),
                hash: String::new(),
            };
            e.hash = crate::audit_hash(&e);
            e
        };
        let e1 = mk(1, "genesis");
        let e2 = mk(2, &e1.hash);
        save_audit(&path, &[e1.clone(), e2.clone()]).unwrap();
        // Stale session saving only seq 1 must not roll back seq 2.
        assert!(save_audit(&path, &[e1.clone()]).is_err());
        assert_eq!(load_audit(&path).unwrap().len(), 2);
        // Divergent same-tip log refused.
        let mut fork = mk(2, &e1.hash);
        fork.detail = "fork".into();
        fork.hash = crate::audit_hash(&fork);
        assert!(save_audit(&path, &[e1.clone(), fork]).is_err());
        // Corrupt existing log is preserved, not replaced.
        std::fs::write(&path, "garbage").unwrap();
        assert!(save_audit(&path, &[e1.clone()]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "garbage");
        #[cfg(unix)]
        {
            // Symlink destination refused; target untouched.
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_atomic(&link, "evil").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
            assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
            // Hardlinked destination refused (rename would fork it).
            let hard = dir.join("hard.txt");
            std::fs::hard_link(&victim, &hard).unwrap();
            assert!(write_atomic(&hard, "evil").is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod firewall2_toctou_tests {
    use super::*;

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-fw2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_refused_for_read_and_write_victim_intact() {
        let dir = fixture("parent");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/prefs.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("linkdir")).unwrap();
        // A parent swapped (or planted) as a symlink must not
        // redirect a prefs/audit read or save into its target.
        assert!(read_text_bounded(&dir.join("linkdir/prefs.txt"), 1024).is_err());
        assert!(write_atomic(&dir.join("linkdir/prefs.txt"), "evil").is_err());
        assert!(write_atomic(&dir.join("linkdir/new.txt"), "evil").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("real/prefs.txt")).unwrap(),
            "keep"
        );
        assert!(!dir.join("real/new.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_read_refuses_symlinked_prefs_and_audit() {
        // Glint #1240 follow-up: the non-fd-relative fallback
        // (Windows) opened by path and followed a planted
        // prefs/audit symlink to its target. The fallback must
        // refuse the link itself; the reparse attribute check
        // covers junctions/other reparse points too.
        assert!(windows_reparse_point(0x0000_0400));
        assert!(windows_reparse_point(0x0000_0420));
        assert!(!windows_reparse_point(0x0000_0020));
        assert!(!windows_reparse_point(0));
        let dir = fixture("fallback-link");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_bytes_bounded_fallback(&victim, 1024).unwrap(), b"keep");
        #[cfg(unix)]
        for name in ["prefs.txt", "audit.txt"] {
            let link = dir.join(name);
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(read_bytes_bounded_fallback(&link, 1024).is_err(), "{name}");
            assert!(read_text_bounded(&link, 1024).is_err(), "{name}");
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expected_contents_and_absent_bind_the_rename() {
        let dir = fixture("expected");
        let path = dir.join("audit.txt");
        // Absent expectation: a file appearing after validation
        // is not clobbered.
        std::fs::write(&path, "appeared").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(write_bytes_atomic(&path, b"new", 0o600, Expected::Absent).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "appeared");
        // Contents expectation: exact validated bytes may be
        // replaced; different bytes may not.
        assert!(write_bytes_atomic(&path, b"new", 0o600, Expected::Contents(b"other")).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "appeared");
        write_bytes_atomic(&path, b"new", 0o600, Expected::Contents(b"appeared")).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        // Nested parents are created and the save round-trips.
        let nested = dir.join("a/b/prefs.txt");
        write_atomic(&nested, "theme=dark").unwrap();
        assert_eq!(read_text_bounded(&nested, 1024).unwrap(), "theme=dark");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod resume2_bundle_tests {
    use super::*;

    fn entry(seq: u64, prev: &str, detail: &str) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: detail.into(),
            prev_hash: prev.into(),
            hash: String::new(),
        };
        e.hash = crate::audit_hash(&e);
        e
    }

    fn fixture(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-fw-resume2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[test]
    fn audit_save_rejects_longer_fork_and_checkpoint_jump() {
        let dir = fixture("fork");
        let path = dir.join("audit.txt");
        let e1 = entry(1, "genesis", "d");
        let e2 = entry(2, &e1.hash, "d");
        save_audit(&path, &[e1.clone(), e2.clone()]).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // Longer fork: rewrites seq 2 and extends past the tip.
        // A tip-only comparison accepted this and discarded e2.
        let fork2 = entry(2, &e1.hash, "fork");
        let fork3 = entry(3, &fork2.hash, "d");
        assert!(save_audit(&path, &[e1.clone(), fork2, fork3]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Checkpoint jump: anchor claims history past the tip.
        let jumped = entry(100, "forgedanchor", "d");
        assert!(save_audit_checkpoint(&path, &[jumped], 99, 99, "forgedanchor").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Checkpoint-only: no entries vouch for the anchor.
        assert!(save_audit_checkpoint(&path, &[], 2, 2, &e2.hash).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Legitimate extension and retention-style compaction
        // (anchor at the existing tip, then a new entry) pass.
        let e3 = entry(3, &e2.hash, "d");
        save_audit(&path, &[e1.clone(), e2.clone(), e3.clone()]).unwrap();
        let e4 = entry(4, &e3.hash, "d");
        save_audit_checkpoint(&path, &[e4.clone()], 3, 3, &e3.hash).unwrap();
        assert_eq!(load_audit(&path).unwrap(), vec![e4]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_save_rejects_self_poisoning_entries() {
        let dir = fixture("poison");
        let path = dir.join("audit.txt");
        let e1 = entry(1, "genesis", "d");
        save_audit(&path, &[e1.clone()]).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // ESC in detail: hash is self-consistent, but no later
        // load would accept the field, so saving must refuse.
        let esc = entry(2, &e1.hash, "bad\u{1b}[31mred");
        assert!(save_audit(&path, &[e1.clone(), esc]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // Bidi/format and oversized fields likewise.
        let bidi = entry(2, &e1.hash, "bad\u{202e}name");
        assert!(save_audit(&path, &[e1.clone(), bidi]).is_err());
        let big = entry(2, &e1.hash, &"x".repeat(crate::AUDIT_FIELD_CAP + 1));
        assert!(save_audit(&path, &[e1.clone(), big]).is_err());
        // Broken hash chain in the proposal itself.
        let mut broken = entry(2, &e1.hash, "d");
        broken.hash = "deadbeef".into();
        assert!(save_audit(&path, &[e1.clone(), broken]).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefs_invalid_first_value_does_not_claim_key() {
        let p = Prefs::from_text(
            "theme=evil\ntheme=dark\nprofile=nope\nprofile=public\nlocale=xx\nlocale=fr\n",
        );
        assert_eq!(p.theme, "dark");
        assert_eq!(p.profile, Profile::Public);
        assert_eq!(p.locale, Locale::Fr);
        // A valid first value still wins over later duplicates.
        assert_eq!(Prefs::from_text("theme=dark\ntheme=light\n").theme, "dark");
    }

    #[test]
    fn log_direction_not_fabricated_from_prose_and_raw_sanitized() {
        // Bracket verdict with no interface fields: prose IN/OUT
        // is not direction evidence.
        let ev = parse_log("[UFW BLOCK] SRC=1.1.1.1 DST=2.2.2.2 DPT=22 seen IN comment\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "unknown");
        let ev = parse_log("[UFW ALLOW] SRC=1.1.1.1 DST=2.2.2.2 DPT=22 going OUT now\n");
        assert_eq!(ev[0].direction, "unknown");
        // Structural plain shape still carries its direction.
        let ev = parse_log("BLOCK OUT SRC=1.1.1.1 DST=2.2.2.2 DPT=22\n");
        assert_eq!(ev[0].direction, "outbound");
        // Raw strips ESC/bidi and stays capped.
        let line = format!(
            "[UFW BLOCK] IN=eth0 SRC=1.1.1.1 DST=2.2.2.2 DPT=22 \u{1b}[31m\u{202e}{}",
            "x".repeat(5000)
        );
        let ev = parse_log(&line);
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].raw.contains('\u{1b}'), "{:?}", ev[0].raw);
        assert!(!ev[0].raw.contains('\u{202e}'), "{:?}", ev[0].raw);
        assert!(ev[0].raw.len() <= 1024);
    }

    #[test]
    fn temp_name_stays_short_for_long_destinations() {
        let long = "a".repeat(255);
        let tmp = short_temp_name(&long, u128::MAX, u64::MAX, 15);
        assert!(tmp.len() < 100, "{tmp}");
        assert_ne!(
            short_temp_name("prefs.txt", 1, 1, 0),
            short_temp_name("audit.txt", 1, 1, 0)
        );
    }
}

#[cfg(test)]
mod firewall4_bundle_tests {
    use super::*;
    use crate::{Backend, FirewallStatus};

    #[test]
    fn checkpoint_only_and_hash_alphabet_refused() {
        assert!(audit_from_text_checkpoint("#checkpoint\t9\t9\tanchorhash").is_err());
        assert!(audit_from_text_checkpoint("#checkpoint\t0\t0\tgenesis").is_ok());
    }

    #[test]
    fn log_direction_conflicting_iface_and_normalization() {
        let ev = parse_log("BLOCK IN IN=eth0 IN=eth1 SRC=::ffff:1.2.3.4 DPT=22 PROTO=tcp\n");
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "unknown");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
    }

    #[test]
    fn health_counts_enabled_only_and_analyze_sanitizes() {
        let mut snap = Snapshot {
            captured_at: 123,
            status: FirewallStatus {
                backend: Backend::Ufw,
                available: true,
                enabled: Some(false),
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: "off\u{1b}[31m\nforged".into(),
                privileged: false,
            },
            rules: vec![],
            warnings: vec!["warn\u{202e}ing\nline".into()],
        };
        let mut disabled = Rule::new_port(
            "web",
            Action::Allow,
            Direction::Inbound,
            crate::Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        disabled.enabled = false;
        snap.rules.push(disabled);
        let health = health_json(&snap);
        assert!(health.contains("\"allow\":0"), "{health}");
        assert!(health.contains("\"warnings\":1"), "{health}");
        let out = analyze(&snap).join("\n");
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "{out:?}"
        );
        assert!(out.contains("firewall is OFF while rules exist"), "{out}");
    }

    #[test]
    fn locale_length_checked() {
        assert_eq!(Locale::parse(&"en-".repeat(100)), None);
    }
}

#[cfg(test)]
mod firewall6_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn dir_trusted_strict_group_write_and_owner() {
        // Own-group-writable parent is not trusted (0o022).
        assert!(!dir_trusted(0o770, 1000, 1000));
        assert!(!dir_trusted(0o775, 1000, 1000));
        assert!(!dir_trusted(0o777, 0, 1000));
        // Foreign-owned 0755 is not trusted.
        assert!(!dir_trusted(0o755, 1001, 1000));
        assert!(dir_trusted(0o755, 1000, 1000));
        assert!(dir_trusted(0o755, 0, 1000));
        // Sticky exception (/tmp ancestor).
        assert!(dir_trusted(0o1777, 0, 1000));
        // Root euid trusts only root-owned.
        assert!(!dir_trusted(0o755, 1000, 0));
    }

    #[test]
    fn parse_log_truncation_is_reported() {
        let long = format!(
            "{}\n[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n",
            "x".repeat(20_000)
        );
        let (events, truncated) = parse_log_detailed(&long);
        assert!(truncated);
        assert_eq!(events.len(), 1);
        assert!(log_summary_detailed(&events, truncated).contains("at least"));
        let (_, clean) =
            parse_log_detailed("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22\n");
        assert!(!clean);
    }

    #[test]
    fn health_json_partial_on_unknown_enabled() {
        let mut snap = Snapshot::default();
        snap.status.enabled = None;
        assert!(health_json(&snap).contains("\"partial\":true"));
    }

    #[test]
    fn audit_hash_alphabet_is_strict() {
        // Non-hex hash refused by the bundle parser alone.
        let text = "1\t42\ta\tfirewall.status\t-\tread\td\tgenesis\tabc\n";
        assert!(audit_from_text(text).is_err());
    }
}

#[cfg(test)]
mod firewall7_bundle_tests {
    use super::*;

    #[test]
    fn preflight_mirrors_save_and_analyze_skips_disabled() {
        let dir = std::env::temp_dir().join(format!("cfw7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("audit.log");
        // Forged anchor, absent file: preflight must refuse.
        assert!(audit_preflight(&path, &[], 0, 0, "forged").is_err());
        audit_preflight(&path, &[], 0, 0, "genesis").unwrap();
        // Group/world-accessible existing log: save would refuse.
        save_audit(&path, &[]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(audit_preflight(&path, &[], 0, 0, "genesis").is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("link.log");
            std::fs::hard_link(&path, &link).unwrap();
            assert!(audit_preflight(&path, &[], 0, 0, "genesis").is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
        // Disabled exposure is not present-tense analyze output.
        let mut snap = crate::demo_snapshot();
        snap.status.available = true;
        snap.status.enabled = Some(true);
        for r in &mut snap.rules {
            r.enabled = false;
        }
        let out = analyze(&snap);
        assert!(!out.iter().any(|l| l.contains("opens SSH")), "{out:?}");
    }
}

#[cfg(test)]
mod firewall_depth_tests {
    use super::*;

    #[test]
    fn analyze_flags_fail_open_default_inbound() {
        let mut snap = crate::demo_snapshot();
        snap.status.available = true;
        snap.status.enabled = Some(true);
        snap.status.default_inbound = Some(crate::Action::Allow);
        let out = analyze(&snap);
        assert!(
            out.iter()
                .any(|l| l.contains("default inbound policy is Allow")),
            "{out:?}"
        );
        // Default Block and unknown defaults are not flagged.
        snap.status.default_inbound = Some(crate::Action::Block);
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
        snap.status.default_inbound = None;
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
        // When the firewall is OFF that finding already says
        // rules are not enforced; no duplicate fail-open line.
        snap.status.default_inbound = Some(crate::Action::Allow);
        snap.status.enabled = Some(false);
        assert!(!analyze(&snap)
            .iter()
            .any(|l| l.contains("default inbound policy is Allow")));
    }
}

#[cfg(test)]
mod firewall_depth2_bundle_tests {
    use super::*;
    use crate::{Backend, FirewallStatus, Protocol};

    #[test]
    fn redaction_precedes_cap_and_covers_bare_keys() {
        let secret = "hunter2hunter2hunter2hunter2";
        // Secret straddling the cap: no partial value survives.
        let text = format!("{} token={secret} tail", "x".repeat(280));
        let out = clean_text(&text, 300);
        assert!(!out.contains(secret), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        assert_eq!(
            redact_secret_tokens("password: hunter2 ok"),
            "password: [redacted] ok"
        );
        assert_eq!(
            redact_secret_tokens("Authorization: Bearer hunter2 ok"),
            "Authorization: Bearer [redacted] ok"
        );
        assert_eq!(
            redact_secret_tokens("see https://user:hunter2@example.com/x"),
            "see https://[redacted]@example.com/x"
        );
        // A `/tail` after a secret value is secret
        // continuation, not a proven path suffix: dropped.
        assert_eq!(
            redact_secret_tokens("/opt/token=hunter2/app"),
            "/opt/token=[redacted]"
        );
    }

    #[test]
    fn log_fields_come_from_run_after_verdict() {
        // A key=value prefix token must not truncate the field
        // run, and DF before PROTO= must not hide proto/ports.
        let ev = parse_log(
            "Jan 1 host note=boot kernel: [UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 LEN=60 ID=7 DF PROTO=TCP SPT=1111 DPT=22\n",
        );
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].direction, "inbound");
        assert_eq!(ev[0].src.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev[0].proto.as_deref(), Some("TCP"));
        assert_eq!(ev[0].dpt, Some(22));
        // Comment fields after a plain verdict are not evidence.
        assert!(parse_log("BLOCK IN note SRC=1.2.3.4 DPT=22\n").is_empty());
        // Secrets in the raw line are redacted before the cap.
        let ev =
            parse_log("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=5.6.7.8 DPT=22 token=hunter2hunter2\n");
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].raw.contains("hunter2"), "{}", ev[0].raw);
        assert!(!format!("{:?}", ev[0]).contains("hunter2"));
    }

    #[test]
    fn log_summary_exact_at_cap_when_not_truncated() {
        let events: Vec<LogEvent> = (0..MAX_LOG_EVENTS)
            .map(|_| LogEvent {
                action: "BLOCK".into(),
                direction: "inbound".into(),
                src: None,
                dst: None,
                proto: None,
                spt: None,
                dpt: None,
                raw: String::new(),
            })
            .collect();
        assert_eq!(
            log_summary_detailed(&events, false),
            format!("{MAX_LOG_EVENTS} events, {MAX_LOG_EVENTS} blocked/denied")
        );
        assert!(log_summary_detailed(&events, true).contains("at least"));
        // Without the detailed flag the cap still reads capped.
        assert!(log_summary(&events).contains("at least"));
    }

    #[test]
    fn a11y_delete_needs_unique_live_selection() {
        let mut snap = Snapshot {
            captured_at: 1,
            status: FirewallStatus {
                backend: Backend::Ufw,
                available: true,
                enabled: Some(true),
                profile: Profile::All,
                default_inbound: None,
                default_outbound: None,
                detail: "ok".into(),
                privileged: false,
            },
            rules: vec![],
            warnings: vec![],
        };
        let mut rule = Rule::new_port(
            "web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        rule.id = "ufw:1".into();
        snap.rules.push(rule.clone());
        let delete_state = |snap: &Snapshot, selected: Option<&str>| {
            a11y_tree(snap, Locale::En, selected)
                .into_iter()
                .find(|n| n.label == "Delete rule")
                .unwrap()
                .state
        };
        assert_eq!(delete_state(&snap, Some("ufw:1")), "enabled");
        assert_eq!(delete_state(&snap, Some("ufw:missing")), "disabled");
        // Duplicate id: ambiguous selection, delete disabled and
        // no row claims to be selected.
        snap.rules.push(rule);
        assert_eq!(delete_state(&snap, Some("ufw:1")), "disabled");
        assert!(a11y_tree(&snap, Locale::En, Some("ufw:1"))
            .iter()
            .all(|n| !n.state.contains("selected")));
        // Demo rule ids disable delete even with a live detail.
        snap.rules.truncate(1);
        snap.rules[0].id = "demo:1".into();
        assert_eq!(delete_state(&snap, Some("demo:1")), "disabled");
    }

    #[test]
    fn health_partial_when_unavailable_and_export_redacts() {
        let mut snap = Snapshot::default();
        snap.status.enabled = Some(true);
        assert!(health_json(&snap).contains("\"partial\":true"));
        // Export: secret redacted before the field cap, and the
        // alteration is counted in a warning instead of silent.
        snap.status.available = true;
        snap.status.detail = "token=hunter2hunter2".into();
        let mut rule = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Outbound,
            "/opt/token=hunter2hunter2/browser",
            Profile::All,
            Backend::WindowsDefender,
        );
        rule.id = "windows:1".into();
        snap.rules.push(rule);
        let out = export_rules_json(&snap);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(
            out.contains("export fields truncated/sanitized/redacted"),
            "{out}"
        );
        assert!(out.contains("\"rules\":["), "{out}");
        // An over-long app path is truncated only with a warning.
        snap.rules[0].app = Some(format!("/{}", "a".repeat(600)));
        snap.status.detail = "ok".into();
        let out = export_rules_json(&snap);
        assert!(out.contains("1 rules and 0 warning/detail"), "{out}");
    }

    #[test]
    fn debug_output_redacts_and_caps() {
        let prefs = Prefs {
            theme: "token=hunter2hunter2".into(),
            profile: Profile::All,
            locale: Locale::En,
        };
        assert!(!format!("{prefs:?}").contains("hunter2"));
        let node = A11yNode {
            role: "alert",
            label: format!("password: hunter2 {}", "x".repeat(1000)),
            state: "warning".into(),
        };
        let dbg = format!("{node:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.len() < 400, "{dbg}");
    }

    #[cfg(unix)]
    #[test]
    fn preflight_refuses_readonly_existing_parent() {
        if euid() == 0 {
            return; // root can write regardless of mode bits
        }
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("cfw-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let path = dir.join("audit.log");
        let result = audit_preflight(&path, &[], 0, 0, "genesis");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(result.is_err(), "read-only parent passed preflight");
    }
}

#[cfg(test)]
mod remy_mustfix_bundle_tests {
    use super::*;

    fn secret() -> String {
        ["hunter", "2secret", "value"].concat()
    }

    #[test]
    fn redactor_corpus_no_leaks() {
        let s = secret();
        let cases = [
            format!("Authorization: Basic {s}"),
            format!("Proxy-Authorization: Basic {s}"),
            format!("Basic {s}"),
            format!("Digest username=\"u\", response={s}"),
            format!("password = {s}"),
            format!("password: {s}"),
            format!("password -> {s}"),
            format!("{{\"password\":\"{s} tailword\"}}"),
            format!("\"password\":{s}"),
            format!("x:password={s}"),
            format!("x=password:{s}"),
            format!("password:={s}"),
            format!("token=\"{s};tailword\""),
            format!("https://user:{s}@example.com/x"),
            format!("https://user%3A{s}@example.com/x"),
            format!("//user:{s}@example.com/x"),
            format!("x-api-key={s}"),
            format!("auth_token={s}"),
            format!("csrf-token={s}"),
            format!("aws_secret_access_key={s}"),
            format!("pass={s}"),
            format!("Cookie: a=1; session={s}"),
            format!("token%3A{s}"),
            format!("%70assword={s}"),
            format!("pass%77ord={s}"),
            format!("bearer%20{s}"),
            format!("password\\u003d{s}"),
            format!("password&#61;{s}"),
            format!("pass\u{1}word={s}"),
            format!("--password {s}"),
            format!("password {s}"),
            format!("bearer={s}"),
            format!("bearer: {s}"),
        ];
        for case in cases {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(&s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains("tailword"), "tail leaked {case:?} -> {out:?}");
        }
    }

    #[test]
    fn redact_before_cap_straddle_sweep() {
        let s = secret();
        let jwt = format!(
            "eyJ{}.{}.{}",
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(20)
        );
        for pad in (0..=96).step_by(8) {
            let out = redact_before_cap(
                &format!("{} https://user:{s}@example.com", "x".repeat(pad)),
                64,
            );
            assert!(!out.contains(&s), "pad {pad}: {out:?}");
            assert!(!out.contains(&s[..8]), "pad {pad}: {out:?}");
            let out = redact_before_cap(&format!("{} {jwt}", "x".repeat(pad)), 64);
            assert!(!out.contains(&jwt[..24]), "jwt pad {pad}: {out:?}");
        }
    }

    #[test]
    fn redactor_suffix_compound_separator_and_shrinkage() {
        let s = secret();
        let tail = "tailsecretvalue";
        let cases = [
            // Suffix after a value delimiter is secret
            // continuation, not a fake path/query tail.
            format!("password={s}/{tail}"),
            format!("password={s};{tail}"),
            format!("password={s},{tail}"),
            format!("password={s}&{tail}"),
            format!("password={s}&{tail}=1"),
            format!("password={s}?{tail}"),
            format!("password={s}#{tail}"),
            format!("password={s}|{tail}"),
            format!("password=\"{s}\"{tail}"),
            format!("password=\"{s}\",{tail}"),
            // Compound keys, bare and assigned.
            format!("token_value={s}"),
            format!("password_hash={s}"),
            format!("api_key_id={s}"),
            format!("private_key_pem={s}"),
            format!("passwordHash={s}"),
            format!("x-api-key {s}"),
            format!("auth_token {s}"),
            format!("aws_secret_access_key {s}"),
            format!("token_value {s}"),
            // Compound separators, attached and spaced: the
            // scheme word must still chain to the credential.
            format!("password:={s}"),
            format!("password=>{s}"),
            format!("password->{s}"),
            format!("password::Bearer {s}"),
            format!("password:=Bearer {s}"),
            format!("password=>Bearer {s}"),
            format!("password:==Bearer {s}"),
            format!("password =: {s}"),
            format!("password = > {s}"),
            format!("password %3D {s}"),
            format!("password =Bearer {s}"),
            format!("password/=Bearer {s}"),
            format!("password;=Bearer {s}"),
            // Audit residuals: suffix pair values, glued
            // delimiters, encoded separators, plural/digit
            // keys, cookie compounds, URL authority tails.
            format!("password=\"abc\",user={s}"),
            format!("token=abc&next={s}"),
            format!("password:-> {s}"),
            format!("password:=->Bearer {s}"),
            format!("password>{s}"),
            format!("token-{s}"),
            format!("foo_password_{s}"),
            format!("password\u{ff1d}{s}"),
            format!("password&equals;{s}"),
            format!("passwords={s}"),
            format!("token2={s}"),
            format!("Cookie=session=abc other={s}"),
            format!("X-Cookie: a=abc b={s}"),
            format!("https://user:pa/{s}@example.com"),
            format!("user:{s}@example.com"),
            format!("otp={s}"),
        ];
        for case in cases {
            let out = redact_secret_tokens(&case);
            assert!(!out.contains(&s), "leaked in {case:?} -> {out:?}");
            assert!(!out.contains(tail), "tail leaked in {case:?} -> {out:?}");
        }
        // Structural suffixes are dropped: the next pair's
        // value is indistinguishable from secret continuation.
        assert_eq!(
            redact_secret_tokens(&format!("token={s}&next=home")),
            "token=[redacted]"
        );
        // Shrinkage second straddle: redacting the first long
        // secret pulls a second, scan-truncated construct
        // inside the cap; its fragment must not show.
        let first = "a".repeat(900);
        for second in [
            format!("https://user:{s}/{tail}/{}", "b".repeat(600)),
            format!("https://user:{s}@{tail}/{}", "b".repeat(600)),
            format!("alice:{s}/{tail}/{}", "b".repeat(600)),
            format!("eyJ{}", "c".repeat(600)),
            format!("Bearer {s}{}", "d".repeat(600)),
        ] {
            let text = format!("password={first} {second}");
            let out = redact_before_cap(&text, 64);
            let capped: String = out.chars().take(64).collect();
            assert!(!capped.contains(&s[..8]), "shrinkage leak: {capped:?}");
            assert!(!capped.contains(tail), "shrinkage tail leak: {capped:?}");
            assert!(!capped.contains("eyJ"), "shrinkage jwt leak: {capped:?}");
        }
    }

    #[test]
    fn redactor_residuals2_no_leaks() {
        let s = "SECRETVALUE123";
        let mut cases: Vec<String> = [
            // Compound keys whose last segment is `key`, exact
            // `key`, and the signature/session-id/jwt keys.
            format!("ssh_key={s}"),
            format!("ssh-key={s}"),
            format!("sshKey={s}"),
            format!("signing_key={s}"),
            format!("signingKey={s}"),
            format!("encryption_key={s}"),
            format!("master_key={s}"),
            format!("key={s}"),
            format!("ssh_key {s}"),
            format!("key {s}"),
            format!("signature={s}"),
            format!("sig={s}"),
            format!("sid={s}"),
            format!("jwt={s}"),
            format!("auth_code={s}"),
            format!("oauth_code={s}"),
            format!("oauth-code={s}"),
            // Fullwidth keys, separator and scheme word; a bare
            // fullwidth key/scheme chains to the next token.
            format!("ｐａｓｓｗｏｒｄ={s}"),
            format!("ｔｏｋｅｎ＝{s}"),
            format!("Ｂｅａｒｅｒ {s}"),
            format!("ｐａｓｓｗｏｒｄ {s}"),
            format!("ｔｏｋｅｎ {s}"),
            // Entity/escape spellings in the key and as the
            // separator (optional semicolon, leading zeros,
            // named entities, \uXXXX, \xXX).
            format!("pass&#119;ord={s}"),
            format!("&#112;assword={s}"),
            format!("password&#61{s}"),
            format!("password&equals{s}"),
            format!("password&#0000061;{s}"),
            format!("password&#x3d{s}"),
            format!("password&colon{s}"),
            format!("pass\\u0077ord={s}"),
            format!("password\\x3d{s}"),
            // Encoded-`@` authority (incl. double-encoded),
            // bare any-separator userinfo, and query keys.
            format!("https://user:{s}%40example.com/"),
            format!("https://user:{s}@example.com/?token={s}"),
            format!("https://user:{s}@example.com/#token={s}"),
            format!("user:{s}@example.com?token={s}"),
            format!("https://user:{s}%2540example.com/"),
            format!("https://user;{s}@example.com/"),
            format!("user;{s}@example.com"),
            format!("user|{s}@example.com"),
            format!("user={s}@example.com"),
            format!("user,{s}@example.com"),
            format!("user+{s}@example.com"),
            format!("https://example.com/?key={s}"),
            format!("https://example.com/?sig={s}"),
            format!("https://example.com/?signature={s}"),
            format!("https://example.com/?sid={s}"),
            format!("https://example.com/?next=home&key={s}"),
            // Prefix-glued keys with no delimiter at all.
            format!("password{s}"),
            format!("token{s}"),
            format!("AuthorizationBearer{s}"),
            format!("secret{s}"),
            format!("apikey{s}"),
            format!("credential{s}"),
            format!("session{s}"),
            format!("cookie{s}"),
            format!("basic{s}"),
            format!("digest{s}"),
            format!("passphrase{s}"),
            format!("tokenvalue {s}"),
            format!("passwordhash {s}"),
            format!("authorizationheader {s}"),
            format!("user*{s}@example.com"),
            format!("user#{s}@example.com"),
            format!("primary_key={s}"),
            format!("ssh_key: {s}"),
            format!("key: {s}"),
            format!("Ｂｅａｒｅｒ：{s}"),
            format!("password&#x3a;{s}"),
            format!("password\\u003a{s}"),
            format!("pass&#x77;ord={s}"),
            format!("https://user={s}@example.com/"),
            format!("https://example.com/?jwt={s}"),
            format!("ｓｓｈ＿ｋｅｙ＝{s}"),
            format!("Authorization：Ｂｅａｒｅｒ {s}"),
            format!("password#Bearer {s}"),
            format!("passwordSECRET=Bearer {s}"),
        ]
        .into_iter()
        .collect();
        // Glued delimiters: every punctuation spelling.
        for c in [
            '#', '@', '+', '~', '!', '$', '%', '^', '&', '*', '(', '[', '{', '<', ';', ',', '?',
            '>', '|', '/', '.', '-', '_', '"', '\'', '`', '\\', ')', ']', '}',
        ] {
            cases.push(format!("password{c}{s}"));
        }
        cases.push(format!("password({s})"));
        cases.push(format!("password[{s}]"));
        cases.push(format!("password{{{s}}}"));
        cases.push(format!("password<{s}>"));
        for case in &cases {
            let out = redact_secret_tokens(case);
            assert!(!out.contains(s), "leaked in {case:?} -> {out:?}");
            let capped = redact_before_cap(case, 300);
            assert!(!capped.contains(s), "cap leaked in {case:?} -> {capped:?}");
        }
        // Innocent text stays innocent: single-segment words
        // merely containing `key`, qualifier/plural remainders,
        // bare `code`, and plain user/host/query shapes.
        for innocent in [
            "monkey=banana",
            "hotkey=banana",
            "monkey banana",
            "hotkey banana",
            "passwordless banana",
            "tokenize banana",
            "secretary banana",
            "passwords",
            "code=200",
            "https://example.com/?next=home",
            "user@example.com",
            "https://user@example.com/",
        ] {
            assert_eq!(
                redact_secret_tokens(innocent),
                innocent,
                "innocent text changed"
            );
        }
        // Quadratic guard: separator/delimiter/encoded-space
        // floods must stay (near-)linear and unchanged.
        let flood = "a=".repeat(1000);
        assert_eq!(redact_before_cap(&flood, 100_000), flood);
        let flood = "a-".repeat(5000);
        assert_eq!(redact_secret_tokens(&flood), flood);
        let flood = "a%20".repeat(2000);
        assert_eq!(redact_secret_tokens(&flood), flood);
        let flood = "a%3d".repeat(2000);
        assert_eq!(redact_secret_tokens(&flood), flood);
    }

    #[cfg(unix)]
    #[test]
    fn preflight_access_readonly_and_long_name() {
        if euid() == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("cfw-remy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let chmod = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        // Write without search cannot create/rename entries.
        for mode in [0o200, 0o600] {
            chmod(&root, mode);
            let result = audit_preflight(&root.join("audit.log"), &[], 0, 0, "genesis");
            chmod(&root, 0o700);
            assert!(result.is_err(), "parent mode {mode:o} passed preflight");
        }
        // Ancestor without search.
        let a = root.join("a");
        let b = a.join("b");
        std::fs::create_dir_all(&b).unwrap();
        chmod(&b, 0o700);
        chmod(&a, 0o600);
        let result = audit_preflight(&b.join("audit.log"), &[], 0, 0, "genesis");
        chmod(&a, 0o700);
        assert!(result.is_err(), "no-search ancestor passed preflight");
        // Read-only existing log.
        let path = root.join("audit.log");
        save_audit(&path, &[]).unwrap();
        chmod(&path, 0o400);
        let result = audit_preflight(&path, &[], 0, 0, "genesis");
        chmod(&path, 0o600);
        assert!(result.is_err(), "read-only log passed preflight");
        // Over-long component, including under a missing parent.
        let long = "a".repeat(256);
        assert!(audit_preflight(&root.join(&long), &[], 0, 0, "genesis").is_err());
        assert!(audit_preflight(&root.join("missing").join(&long), &[], 0, 0, "genesis").is_err());
        // Missing nested parent: created dirs get exact 0700.
        let nested = root.join("new1").join("new2").join("audit.log");
        save_audit(&nested, &[]).unwrap();
        let mode = std::fs::metadata(root.join("new1"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&root);
    }
}
