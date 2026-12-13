//! Platform-specific FD-confined filesystem mutation primitives.
//!
//! - Linux/Android: `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
//!   RESOLVE_NO_XDEV)` for parent-directory resolution and `renameat2(RENAME_NOREPLACE)` for
//!   no-clobber installs. A missing or seccomp-blocked `openat2` fails closed.
//! - macOS / Apple: FD-relative component-wise `O_DIRECTORY | O_NOFOLLOW` traversal (verifying
//!   `st_dev` at every hop), `rustix::fs::renameat_with(RenameFlags::NOREPLACE)` (`RENAME_EXCL`),
//!   and `cap-std >= 4.0.3` for permitted replacements between already-open directory handles.
//! - Other Unix platforms lack an atomic no-clobber rename primitive in `rustix` and fail closed.
//! - Non-Unix platforms fail closed with [`ApplyError::UnsupportedPlatformPrimitive`].
//!
//! Every mutation operates relative to an already-open, verified directory file descriptor and a
//! single validated leaf component. Untrusted relative paths are never joined onto host paths.

#![forbid(unsafe_code)]

use crate::error::ApplyError;

#[cfg(unix)]
pub(crate) use unix_impl::{
    ConfinedDir, TxnDir, create_dir_confined, create_txn_dir_same_fs, open_parent_dir_confined,
    probe_txn_parent_same_fs, remove_txn_dir, rename_confined, restore_from_txn, rmdir_confined,
    set_dir_mode_confined, set_file_mode_confined, symlink_confined, unlink_file_confined,
    write_txn_file,
};

#[cfg(not(unix))]
pub(crate) use fallback_impl::{
    ConfinedDir, TxnDir, create_dir_confined, create_txn_dir_same_fs, open_parent_dir_confined,
    probe_txn_parent_same_fs, remove_txn_dir, rename_confined, restore_from_txn, rmdir_confined,
    set_dir_mode_confined, set_file_mode_confined, symlink_confined, unlink_file_confined,
    write_txn_file,
};

/// Name prefix of the private same-filesystem transaction/backup directory created as a sibling
/// of the workspace root.
pub(crate) const TXN_DIR_PREFIX: &str = ".patchseal-txn-";

/// Verifies at runtime that required platform confinement primitives are available.
///
/// - Linux/Android: probes `openat2` with the full `RESOLVE_*` confinement flag set. `ENOSYS`
///   (old kernel), `EPERM` (seccomp filter), or any other probe failure fails closed.
/// - Apple platforms: FD-relative confinement and `RENAME_EXCL` are always available.
/// - Other Unix platforms: fail closed (no atomic no-clobber rename primitive).
/// - Non-Unix platforms: fail closed.
pub fn verify_platform_capabilities() -> Result<(), ApplyError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unix_impl::probe_openat2()
    }
    #[cfg(all(
        unix,
        target_vendor = "apple",
        not(any(target_os = "linux", target_os = "android"))
    ))]
    {
        Ok(())
    }
    #[cfg(all(
        unix,
        not(target_vendor = "apple"),
        not(any(target_os = "linux", target_os = "android"))
    ))]
    {
        Err(ApplyError::UnsupportedPlatformPrimitive(
            "atomic no-clobber rename (RENAME_NOREPLACE / RENAME_EXCL) is unavailable on this \
             Unix platform in v0.1"
                .to_owned(),
        ))
    }
    #[cfg(not(unix))]
    {
        Err(ApplyError::UnsupportedPlatformPrimitive(
            "Unix FD confinement required in v0.1".to_owned(),
        ))
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::io::Write as _;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::TXN_DIR_PREFIX;
    use crate::error::{ApplyError, escape_raw_bytes};
    use crate::fs_safe::SafeDir;
    use crate::types::RelPath;

    /// Maximum `EAGAIN`/`EINTR` retries for confined `openat2` resolution.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const MAX_RESOLVE_RETRIES: u32 = 8;
    /// Maximum attempts to allocate a unique transaction directory name.
    const MAX_TXN_NAME_ATTEMPTS: u32 = 64;
    /// Process-wide counter making transaction directory names unique.
    static TXN_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Directory handle opened through FD-relative confined resolution beneath an apply root.
    #[derive(Debug)]
    pub(crate) struct ConfinedDir {
        fd: OwnedFd,
        dev: u64,
    }

    impl ConfinedDir {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    /// Private `0700` transaction/backup directory created as a same-filesystem sibling of the
    /// workspace root.
    #[derive(Debug)]
    pub(crate) struct TxnDir {
        path: PathBuf,
        name: String,
        parent: OwnedFd,
        dir: OwnedFd,
    }

    impl TxnDir {
        /// Returns the on-disk path of this transaction directory (diagnostics/recovery only).
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        fn as_fd(&self) -> BorrowedFd<'_> {
            self.dir.as_fd()
        }
    }

    /// Minimal subset of `struct stat` used for confinement checks.
    struct StatLite {
        kind: FileType,
        mode: u32,
        dev: u64,
        ino: u64,
    }

    /// Converts a platform `struct stat` (field widths differ across Unix targets).
    #[allow(clippy::unnecessary_cast)]
    fn stat_lite(st: &rustix::fs::Stat) -> StatLite {
        StatLite {
            kind: FileType::from_raw_mode(st.st_mode as rustix::fs::RawMode),
            mode: (st.st_mode as u32) & 0o7777,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        }
    }

    fn fstat_lite<Fd: AsFd>(fd: Fd, context: &str) -> Result<StatLite, ApplyError> {
        rustix::fs::fstat(fd)
            .map(|st| stat_lite(&st))
            .map_err(|err| io_err(context, err))
    }

    /// Builds a permission [`Mode`] from raw bits (`mode_t` is `u16` on Apple targets).
    #[allow(clippy::unnecessary_cast)]
    fn perm_mode(bits: u32) -> Mode {
        Mode::from_raw_mode((bits & 0o7777) as rustix::fs::RawMode)
    }

    const fn dir_oflags() -> OFlags {
        OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC)
    }

    fn io_err(context: impl Into<String>, err: Errno) -> ApplyError {
        ApplyError::io(context, std::io::Error::from(err))
    }

    fn display(rel: &RelPath) -> String {
        escape_raw_bytes(rel.as_str().as_bytes())
    }

    fn drift(rel: &RelPath, detail: impl Into<String>) -> ApplyError {
        ApplyError::BaseDrift {
            rel_path: display(rel),
            detail: detail.into(),
        }
    }

    fn symlink_escape(rel: &RelPath) -> ApplyError {
        ApplyError::SymlinkEscape {
            rel_path: display(rel),
        }
    }

    fn is_errno(err: &std::io::Error, errno: Errno) -> bool {
        err.raw_os_error() == Some(errno.raw_os_error())
    }

    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)`
    /// with a bounded `EAGAIN`/`EINTR` retry loop.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn openat2_confined(
        dirfd: BorrowedFd<'_>,
        path: &str,
        oflags: OFlags,
    ) -> rustix::io::Result<OwnedFd> {
        use rustix::fs::ResolveFlags;
        let resolve = ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV;
        let mut retries = 0u32;
        loop {
            match rustix::fs::openat2(dirfd, path, oflags, Mode::empty(), resolve) {
                Err(err)
                    if (err == Errno::AGAIN || err == Errno::INTR)
                        && retries < MAX_RESOLVE_RETRIES =>
                {
                    retries += 1;
                }
                other => return other,
            }
        }
    }

    /// Probes `openat2` support on `/` (fail-closed on `ENOSYS` / `EPERM` / any other error).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn probe_openat2() -> Result<(), ApplyError> {
        let root = rustix::fs::openat(
            rustix::fs::CWD,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_err("open '/' for openat2 capability probe", err))?;
        match openat2_confined(
            root.as_fd(),
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        ) {
            Ok(_) => Ok(()),
            Err(err) if err == Errno::NOSYS || err == Errno::PERM => {
                Err(ApplyError::UnsupportedPlatformPrimitive(
                    "Linux openat2 unavailable (ENOSYS or blocked by a seccomp filter)".to_owned(),
                ))
            }
            Err(err) => Err(ApplyError::UnsupportedPlatformPrimitive(format!(
                "Linux openat2 capability probe failed: {err}"
            ))),
        }
    }

    /// Maps a confined directory-resolution errno to an [`ApplyError`].
    fn map_resolve_err(err: Errno, dir: &RelPath, target: &RelPath) -> ApplyError {
        if err == Errno::LOOP || err == Errno::XDEV {
            symlink_escape(target)
        } else if err == Errno::NOENT {
            drift(
                target,
                format!("parent directory '{}' is missing", display(dir)),
            )
        } else if err == Errno::NOSYS {
            ApplyError::UnsupportedPlatformPrimitive(
                "confined directory resolution primitive unavailable".to_owned(),
            )
        } else {
            io_err(format!("open parent directory '{}'", display(dir)), err)
        }
    }

    /// Verifies a freshly opened directory descriptor is a directory on the root device.
    fn finish_dir(
        fd: OwnedFd,
        root: &SafeDir,
        target: &RelPath,
    ) -> Result<ConfinedDir, ApplyError> {
        let st = fstat_lite(&fd, "fstat confined directory")?;
        if st.kind != FileType::Directory {
            return Err(drift(target, "parent is no longer a directory"));
        }
        if st.dev != root.dev() {
            return Err(symlink_escape(target));
        }
        Ok(ConfinedDir { fd, dev: st.dev })
    }

    /// Portable component-wise `openat(O_DIRECTORY | O_NOFOLLOW)` traversal of `dir` verifying
    /// `st_dev == root.dev()` at every hop. Errors are attributed to `target`.
    pub(super) fn open_dir_componentwise(
        root: &SafeDir,
        dir: &RelPath,
        target: &RelPath,
    ) -> Result<ConfinedDir, ApplyError> {
        let mut current: Option<OwnedFd> = None;
        for comp in dir.components() {
            let next = {
                let parent_fd = current.as_ref().map_or_else(|| root.as_fd(), AsFd::as_fd);
                match rustix::fs::openat(parent_fd, comp, dir_oflags(), Mode::empty()) {
                    Ok(fd) => fd,
                    Err(err) if err == Errno::NOTDIR || err == Errno::LOOP => {
                        let is_symlink =
                            rustix::fs::statat(parent_fd, comp, AtFlags::SYMLINK_NOFOLLOW)
                                .is_ok_and(|st| stat_lite(&st).kind == FileType::Symlink);
                        return Err(if is_symlink || err == Errno::LOOP {
                            symlink_escape(target)
                        } else {
                            drift(
                                target,
                                format!(
                                    "component '{}' of parent '{}' is not a directory",
                                    escape_raw_bytes(comp.as_bytes()),
                                    display(dir)
                                ),
                            )
                        });
                    }
                    Err(err) => return Err(map_resolve_err(err, dir, target)),
                }
            };
            let st = fstat_lite(&next, "fstat parent component")?;
            if st.kind != FileType::Directory || st.dev != root.dev() {
                return Err(symlink_escape(target));
            }
            current = Some(next);
        }
        match current {
            Some(fd) => finish_dir(fd, root, target),
            None => Err(drift(target, "empty parent directory path")),
        }
    }

    /// Opens the parent directory of `rel_path` beneath `root` without following any symlink.
    ///
    /// Top-level entries reopen `"."` on the root descriptor and verify `(st_dev, st_ino)`.
    pub(crate) fn open_parent_dir_confined(
        root: &SafeDir,
        rel_path: &RelPath,
    ) -> Result<ConfinedDir, ApplyError> {
        let Some(parent) = rel_path.parent() else {
            let fd = rustix::fs::openat(
                root.as_fd(),
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| io_err("reopen workspace root directory", err))?;
            let st = fstat_lite(&fd, "fstat workspace root directory")?;
            if st.dev != root.dev() || st.ino != root.ino() {
                return Err(ApplyError::RootIdentityChanged);
            }
            return Ok(ConfinedDir { fd, dev: st.dev });
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match openat2_confined(
                root.as_fd(),
                parent.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            ) {
                Ok(fd) => finish_dir(fd, root, rel_path),
                // `O_DIRECTORY` reports `ENOTDIR` for both symlink and plain non-directory
                // components: classify precisely with a no-follow component walk.
                Err(err) if err == Errno::NOTDIR => open_dir_componentwise(root, &parent, rel_path),
                Err(err) => Err(map_resolve_err(err, &parent, rel_path)),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            open_dir_componentwise(root, &parent, rel_path)
        }
    }

    /// Opens the parent directory of the trusted (canonical) workspace root path and verifies it
    /// lives on the root device, contains the pinned root as a direct child, and (on Linux)
    /// shares the root's mount.
    fn open_txn_parent(root: &SafeDir, root_path: &Path) -> Result<(OwnedFd, PathBuf), ApplyError> {
        let no_parent = || ApplyError::CrossDeviceTransactionDir {
            detail: "workspace root has no parent directory for a sibling transaction directory"
                .to_owned(),
        };
        let parent_path = root_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(no_parent)?;
        let root_name = root_path.file_name().ok_or_else(no_parent)?;
        let parent = rustix::fs::openat(
            rustix::fs::CWD,
            parent_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            io_err(
                format!(
                    "open parent directory '{}' of workspace root",
                    parent_path.display()
                ),
                err,
            )
        })?;
        let st = fstat_lite(&parent, "fstat workspace root parent directory")?;
        if st.kind != FileType::Directory {
            return Err(io_err(
                "workspace root parent is not a directory",
                Errno::NOTDIR,
            ));
        }
        if st.dev != root.dev() {
            return Err(ApplyError::CrossDeviceTransactionDir {
                detail: "the workspace root's parent directory is on a different filesystem \
                         (the workspace root is a mount point)"
                    .to_owned(),
            });
        }
        match rustix::fs::statat(&parent, root_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(child) => {
                let child = stat_lite(&child);
                if child.dev != root.dev() || child.ino != root.ino() {
                    return Err(ApplyError::RootIdentityChanged);
                }
            }
            Err(_) => return Err(ApplyError::RootIdentityChanged),
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let (Some(a), Some(b)) = (mount_id(parent.as_fd()), mount_id(root.as_fd()))
                && a != b
            {
                return Err(ApplyError::CrossDeviceTransactionDir {
                    detail: "the workspace root is a separate mount from its parent directory"
                        .to_owned(),
                });
            }
        }
        Ok((parent, parent_path.to_path_buf()))
    }

    /// Returns the mount ID of `fd` via `statx(STATX_MNT_ID)` when the kernel reports it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn mount_id(fd: BorrowedFd<'_>) -> Option<u64> {
        use rustix::fs::StatxFlags;
        let stx = rustix::fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).ok()?;
        (stx.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(stx.stx_mnt_id)
    }

    /// Verifies (without creating anything) that a same-filesystem sibling transaction
    /// directory could be placed next to the workspace root (used by `--dry-run`).
    pub(crate) fn probe_txn_parent_same_fs(
        root: &SafeDir,
        root_path: &Path,
    ) -> Result<(), ApplyError> {
        open_txn_parent(root, root_path).map(|_| ())
    }

    /// Creates a unique private `0700` transaction directory next to the workspace root on the
    /// same filesystem (`EXDEV` / cross-device placement fails closed).
    pub(crate) fn create_txn_dir_same_fs(
        root: &SafeDir,
        root_path: &Path,
    ) -> Result<TxnDir, ApplyError> {
        let (parent, parent_path) = open_txn_parent(root, root_path)?;
        let pid = std::process::id();
        let mut chosen: Option<String> = None;
        for _ in 0..MAX_TXN_NAME_ATTEMPTS {
            let n = TXN_COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!("{TXN_DIR_PREFIX}{pid}-{n}");
            match rustix::fs::mkdirat(&parent, name.as_str(), perm_mode(0o700)) {
                Ok(()) => {
                    chosen = Some(name);
                    break;
                }
                Err(err) if err == Errno::EXIST => {}
                Err(err) if err == Errno::XDEV => {
                    return Err(ApplyError::CrossDeviceTransactionDir {
                        detail: "creating the transaction directory crossed devices (EXDEV)"
                            .to_owned(),
                    });
                }
                Err(err) => return Err(io_err("create transaction directory", err)),
            }
        }
        let Some(name) = chosen else {
            return Err(io_err(
                "allocate a unique transaction directory name",
                Errno::EXIST,
            ));
        };
        let dir = match rustix::fs::openat(&parent, name.as_str(), dir_oflags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(err) => {
                let _ = rustix::fs::unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR);
                return Err(io_err("open transaction directory", err));
            }
        };
        let txn = TxnDir {
            path: parent_path.join(&name),
            name,
            parent,
            dir,
        };
        if let Err(err) = verify_new_txn(&txn, root) {
            let _ = remove_txn_dir(&txn);
            return Err(err);
        }
        Ok(txn)
    }

    /// Enforces exact `0700` permissions (independent of umask) and same-device placement.
    fn verify_new_txn(txn: &TxnDir, root: &SafeDir) -> Result<(), ApplyError> {
        let st = fstat_lite(txn.as_fd(), "fstat transaction directory")?;
        if st.kind != FileType::Directory || st.dev != root.dev() {
            return Err(ApplyError::CrossDeviceTransactionDir {
                detail: "transaction directory is not on the workspace root filesystem".to_owned(),
            });
        }
        rustix::fs::fchmod(txn.as_fd(), perm_mode(0o700))
            .map_err(|err| io_err("restrict transaction directory to 0700", err))?;
        let st = fstat_lite(txn.as_fd(), "fstat transaction directory")?;
        if st.mode & 0o777 != 0o700 {
            return Err(io_err(
                "transaction directory permissions are not exactly 0700",
                Errno::PERM,
            ));
        }
        Ok(())
    }

    /// Removes every entry of the transaction directory and then the directory itself.
    pub(crate) fn remove_txn_dir(txn: &TxnDir) -> Result<(), String> {
        let stream = rustix::fs::Dir::read_from(txn.as_fd())
            .map_err(|err| format!("open transaction directory listing: {err}"))?;
        let mut names = Vec::new();
        for item in stream {
            let entry = item.map_err(|err| format!("read transaction directory: {err}"))?;
            let name = entry.file_name().to_owned();
            if name.as_bytes() != b"." && name.as_bytes() != b".." {
                names.push(name);
            }
        }
        for name in &names {
            rustix::fs::unlinkat(txn.as_fd(), name.as_c_str(), AtFlags::empty()).map_err(
                |err| {
                    format!(
                        "remove transaction entry '{}': {err}",
                        escape_raw_bytes(name.as_bytes())
                    )
                },
            )?;
        }
        rustix::fs::unlinkat(&txn.parent, txn.name.as_str(), AtFlags::REMOVEDIR)
            .map_err(|err| format!("remove transaction directory: {err}"))
    }

    /// Creates `name` inside the transaction directory (`O_CREAT | O_EXCL | O_NOFOLLOW`), writes
    /// `bytes`, sets the exact permission bits with `fchmod` (bypassing umask), and syncs it.
    pub(crate) fn write_txn_file(
        txn: &TxnDir,
        name: &str,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), ApplyError> {
        let fd = rustix::fs::openat(
            txn.as_fd(),
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            perm_mode(0o600),
        )
        .map_err(|err| io_err(format!("create transaction file '{name}'"), err))?;
        let mut file = std::fs::File::from(fd);
        file.write_all(bytes)
            .map_err(|err| ApplyError::io(format!("write transaction file '{name}'"), err))?;
        rustix::fs::fchmod(&file, perm_mode(mode))
            .map_err(|err| io_err(format!("set mode of transaction file '{name}'"), err))?;
        file.sync_all()
            .map_err(|err| ApplyError::io(format!("sync transaction file '{name}'"), err))
    }

    /// Atomic `RENAME_NOREPLACE` (Linux) / `RENAME_EXCL` (Apple).
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn rename_noreplace(
        from_dir: BorrowedFd<'_>,
        from: &str,
        to_dir: BorrowedFd<'_>,
        to: &str,
    ) -> std::io::Result<()> {
        rustix::fs::renameat_with(
            from_dir,
            from,
            to_dir,
            to,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(std::io::Error::from)
    }

    /// No atomic no-clobber rename on this platform: fail closed.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn rename_noreplace(
        _from_dir: BorrowedFd<'_>,
        _from: &str,
        _to_dir: BorrowedFd<'_>,
        _to: &str,
    ) -> std::io::Result<()> {
        Err(std::io::Error::from(Errno::NOSYS))
    }

    /// Atomic same-filesystem replacing rename (`renameat`).
    #[cfg(not(target_vendor = "apple"))]
    fn rename_replace(
        from_dir: BorrowedFd<'_>,
        from: &str,
        to_dir: BorrowedFd<'_>,
        to: &str,
    ) -> std::io::Result<()> {
        rustix::fs::renameat(from_dir, from, to_dir, to).map_err(std::io::Error::from)
    }

    /// Atomic same-filesystem replacing rename through `cap-std` directory capabilities.
    #[cfg(target_vendor = "apple")]
    fn rename_replace(
        from_dir: BorrowedFd<'_>,
        from: &str,
        to_dir: BorrowedFd<'_>,
        to: &str,
    ) -> std::io::Result<()> {
        let src =
            cap_std::fs::Dir::from_std_file(std::fs::File::from(from_dir.try_clone_to_owned()?));
        let dst =
            cap_std::fs::Dir::from_std_file(std::fs::File::from(to_dir.try_clone_to_owned()?));
        src.rename(from, &dst, to)
    }

    /// Shared rename with errno mapping.
    fn rename_fds(
        from_dir: BorrowedFd<'_>,
        from: &str,
        to_dir: BorrowedFd<'_>,
        to: &str,
        noreplace: bool,
        to_rel: &RelPath,
    ) -> Result<(), ApplyError> {
        let result = if noreplace {
            rename_noreplace(from_dir, from, to_dir, to)
        } else {
            rename_replace(from_dir, from, to_dir, to)
        };
        result.map_err(|err| {
            if noreplace && (is_errno(&err, Errno::EXIST) || is_errno(&err, Errno::NOTEMPTY)) {
                ApplyError::TargetExists {
                    rel_path: display(to_rel),
                }
            } else if is_errno(&err, Errno::XDEV) {
                ApplyError::CrossDeviceTransactionDir {
                    detail: format!("rename onto '{}' crossed devices (EXDEV)", display(to_rel)),
                }
            } else if noreplace && (is_errno(&err, Errno::NOSYS) || is_errno(&err, Errno::INVAL)) {
                ApplyError::UnsupportedPlatformPrimitive(
                    "atomic no-clobber rename is not supported by this filesystem".to_owned(),
                )
            } else if is_errno(&err, Errno::NOENT) {
                drift(to_rel, "rename source or target directory vanished")
            } else {
                ApplyError::io(format!("rename onto '{}'", display(to_rel)), err)
            }
        })
    }

    /// Moves `txn_name` from the transaction directory onto `parent/leaf`.
    ///
    /// `noreplace == true` uses `RENAME_NOREPLACE` (`EEXIST` -> [`ApplyError::TargetExists`]);
    /// otherwise the target is atomically replaced.
    pub(crate) fn restore_from_txn(
        txn: &TxnDir,
        txn_name: &str,
        parent: &ConfinedDir,
        leaf: &str,
        noreplace: bool,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        rename_fds(
            txn.as_fd(),
            txn_name,
            parent.as_fd(),
            leaf,
            noreplace,
            rel_path,
        )
    }

    /// Renames `from_parent/from_leaf` onto `to_parent/to_leaf` (optionally `NOREPLACE`).
    pub(crate) fn rename_confined(
        from_parent: &ConfinedDir,
        from_leaf: &str,
        to_parent: &ConfinedDir,
        to_leaf: &str,
        noreplace: bool,
        to_rel: &RelPath,
    ) -> Result<(), ApplyError> {
        rename_fds(
            from_parent.as_fd(),
            from_leaf,
            to_parent.as_fd(),
            to_leaf,
            noreplace,
            to_rel,
        )
    }

    /// Creates directory `parent/leaf` with private `0700` bits (`EEXIST` ->
    /// [`ApplyError::TargetExists`]); callers set the final mode via [`set_dir_mode_confined`].
    pub(crate) fn create_dir_confined(
        parent: &ConfinedDir,
        leaf: &str,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        rustix::fs::mkdirat(parent.as_fd(), leaf, perm_mode(0o700)).map_err(|err| {
            if err == Errno::EXIST {
                ApplyError::TargetExists {
                    rel_path: display(rel_path),
                }
            } else if err == Errno::NOENT {
                drift(rel_path, "parent directory vanished")
            } else {
                io_err(format!("create directory '{}'", display(rel_path)), err)
            }
        })
    }

    /// Sets exact permission bits on directory `parent/leaf` (opened `O_DIRECTORY | O_NOFOLLOW`).
    pub(crate) fn set_dir_mode_confined(
        parent: &ConfinedDir,
        leaf: &str,
        mode: u32,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        let fd = rustix::fs::openat(parent.as_fd(), leaf, dir_oflags(), Mode::empty()).map_err(
            |err| {
                if err == Errno::LOOP || err == Errno::NOTDIR {
                    symlink_escape(rel_path)
                } else {
                    io_err(format!("open directory '{}'", display(rel_path)), err)
                }
            },
        )?;
        let st = fstat_lite(&fd, "fstat directory")?;
        if st.kind != FileType::Directory || st.dev != parent.dev {
            return Err(symlink_escape(rel_path));
        }
        rustix::fs::fchmod(&fd, perm_mode(mode)).map_err(|err| {
            io_err(
                format!("set mode of directory '{}'", display(rel_path)),
                err,
            )
        })
    }

    /// Removes the non-directory entry `parent/leaf` without following symlinks.
    pub(crate) fn unlink_file_confined(
        parent: &ConfinedDir,
        leaf: &str,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        rustix::fs::unlinkat(parent.as_fd(), leaf, AtFlags::empty()).map_err(|err| {
            if err == Errno::NOENT {
                drift(rel_path, "entry vanished before removal")
            } else {
                io_err(format!("remove '{}'", display(rel_path)), err)
            }
        })
    }

    /// Removes the empty directory `parent/leaf`.
    pub(crate) fn rmdir_confined(
        parent: &ConfinedDir,
        leaf: &str,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        rustix::fs::unlinkat(parent.as_fd(), leaf, AtFlags::REMOVEDIR).map_err(|err| {
            if err == Errno::NOTEMPTY || err == Errno::EXIST {
                drift(rel_path, "directory is not empty")
            } else if err == Errno::NOENT {
                drift(rel_path, "directory vanished before removal")
            } else if err == Errno::NOTDIR {
                drift(rel_path, "entry is no longer a directory")
            } else {
                io_err(format!("remove directory '{}'", display(rel_path)), err)
            }
        })
    }

    /// Re-creates a host symbolic link `parent/leaf -> target` (rollback of a deleted symlink).
    pub(crate) fn symlink_confined(
        target: &[u8],
        parent: &ConfinedDir,
        leaf: &str,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        rustix::fs::symlinkat(target, parent.as_fd(), leaf).map_err(|err| {
            if err == Errno::EXIST {
                ApplyError::TargetExists {
                    rel_path: display(rel_path),
                }
            } else {
                io_err(format!("restore symlink '{}'", display(rel_path)), err)
            }
        })
    }

    /// Sets exact permission bits on the regular file `parent/leaf`, opened with
    /// `O_NOFOLLOW | O_NONBLOCK` and verified as a regular file on the parent's device.
    pub(crate) fn set_file_mode_confined(
        parent: &ConfinedDir,
        leaf: &str,
        mode: u32,
        rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        let fd = rustix::fs::openat(
            parent.as_fd(),
            leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map_err(|err| {
            if err == Errno::LOOP {
                symlink_escape(rel_path)
            } else if err == Errno::NOENT {
                drift(rel_path, "file vanished before mode change")
            } else {
                io_err(format!("open '{}' for mode change", display(rel_path)), err)
            }
        })?;
        let st = fstat_lite(&fd, "fstat file for mode change")?;
        if st.kind != FileType::RegularFile {
            return Err(drift(rel_path, "entry is no longer a regular file"));
        }
        if st.dev != parent.dev {
            return Err(symlink_escape(rel_path));
        }
        rustix::fs::fchmod(&fd, perm_mode(mode))
            .map_err(|err| io_err(format!("set mode of '{}'", display(rel_path)), err))
    }
}

/// Fail-closed stand-ins for non-Unix targets (never reached: [`verify_platform_capabilities`]
/// rejects these platforms before any handle can be constructed).
#[cfg(not(unix))]
mod fallback_impl {
    use std::path::{Path, PathBuf};

    use crate::error::ApplyError;
    use crate::fs_safe::SafeDir;
    use crate::types::RelPath;

    fn unsupported() -> ApplyError {
        ApplyError::UnsupportedPlatformPrimitive("Unix FD confinement required in v0.1".to_owned())
    }

    /// Placeholder confined directory handle.
    #[derive(Debug)]
    pub(crate) struct ConfinedDir;

    /// Placeholder transaction directory handle.
    #[derive(Debug)]
    pub(crate) struct TxnDir {
        path: PathBuf,
    }

    impl TxnDir {
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    pub(crate) fn open_parent_dir_confined(
        _root: &SafeDir,
        _rel_path: &RelPath,
    ) -> Result<ConfinedDir, ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn probe_txn_parent_same_fs(
        _root: &SafeDir,
        _root_path: &Path,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn create_txn_dir_same_fs(
        _root: &SafeDir,
        _root_path: &Path,
    ) -> Result<TxnDir, ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn remove_txn_dir(_txn: &TxnDir) -> Result<(), String> {
        Err("Unix FD confinement required in v0.1".to_owned())
    }

    pub(crate) fn write_txn_file(
        _txn: &TxnDir,
        _name: &str,
        _bytes: &[u8],
        _mode: u32,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn restore_from_txn(
        _txn: &TxnDir,
        _txn_name: &str,
        _parent: &ConfinedDir,
        _leaf: &str,
        _noreplace: bool,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn rename_confined(
        _from_parent: &ConfinedDir,
        _from_leaf: &str,
        _to_parent: &ConfinedDir,
        _to_leaf: &str,
        _noreplace: bool,
        _to_rel: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn create_dir_confined(
        _parent: &ConfinedDir,
        _leaf: &str,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn set_dir_mode_confined(
        _parent: &ConfinedDir,
        _leaf: &str,
        _mode: u32,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn unlink_file_confined(
        _parent: &ConfinedDir,
        _leaf: &str,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn rmdir_confined(
        _parent: &ConfinedDir,
        _leaf: &str,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn symlink_confined(
        _target: &[u8],
        _parent: &ConfinedDir,
        _leaf: &str,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }

    pub(crate) fn set_file_mode_confined(
        _parent: &ConfinedDir,
        _leaf: &str,
        _mode: u32,
        _rel_path: &RelPath,
    ) -> Result<(), ApplyError> {
        Err(unsupported())
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::fs_safe::SafeDir;
    use crate::types::{Limits, RelPath};

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &Limits::default()).unwrap()
    }

    fn setup() -> (tempfile::TempDir, PathBuf, SafeDir) {
        let td = tempfile::TempDir::new().unwrap();
        let base = std::fs::canonicalize(td.path()).unwrap();
        let host = base.join("host");
        std::fs::create_dir_all(host.join("dir/sub")).unwrap();
        std::fs::create_dir(base.join("outside")).unwrap();
        symlink(base.join("outside"), host.join("link")).unwrap();
        std::fs::write(host.join("file.txt"), b"x").unwrap();
        let sd = SafeDir::open_root(&host).unwrap();
        (td, host, sd)
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn platform_capabilities_available_on_supported_unix() {
        verify_platform_capabilities().unwrap();
    }

    #[test]
    fn parent_resolution_is_confined() {
        let (_td, _host, sd) = setup();
        open_parent_dir_confined(&sd, &rel("top.txt")).unwrap();
        open_parent_dir_confined(&sd, &rel("dir/sub/new.txt")).unwrap();
        let err = open_parent_dir_confined(&sd, &rel("link/x.txt")).unwrap_err();
        assert!(matches!(err, ApplyError::SymlinkEscape { .. }), "{err:?}");
        let err = open_parent_dir_confined(&sd, &rel("dir/missing/x")).unwrap_err();
        assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
        let err = open_parent_dir_confined(&sd, &rel("file.txt/x")).unwrap_err();
        assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");

        // The portable component-wise traversal classifies identically.
        unix_impl::open_dir_componentwise(&sd, &rel("dir/sub"), &rel("dir/sub/x")).unwrap();
        for (dir, target, symlink_expected) in [
            ("link", "link/x", true),
            ("link/a", "link/a/x", true),
            ("file.txt", "file.txt/x", false),
            ("missing", "missing/x", false),
        ] {
            let err = unix_impl::open_dir_componentwise(&sd, &rel(dir), &rel(target)).unwrap_err();
            if symlink_expected {
                assert!(matches!(err, ApplyError::SymlinkEscape { .. }), "{err:?}");
            } else {
                assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
            }
        }
    }

    #[test]
    fn txn_dir_is_private_sibling_and_removable() {
        let (_td, host, sd) = setup();
        probe_txn_parent_same_fs(&sd, &host).unwrap();
        let txn = create_txn_dir_same_fs(&sd, &host).unwrap();
        assert_eq!(txn.path().parent(), host.parent());
        assert!(
            txn.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(TXN_DIR_PREFIX)
        );
        assert_eq!(mode_of(txn.path()), 0o700);
        write_txn_file(&txn, "t0", b"payload", 0o755).unwrap();
        assert_eq!(mode_of(&txn.path().join("t0")), 0o755);
        let err = write_txn_file(&txn, "t0", b"again", 0o644).unwrap_err();
        assert!(matches!(err, ApplyError::Io { .. }), "{err:?}");
        remove_txn_dir(&txn).unwrap();
        assert!(!txn.path().exists());
    }

    #[test]
    fn txn_dir_rejects_root_without_parent_and_mismatched_root() {
        let (_td, host, sd) = setup();
        let err = create_txn_dir_same_fs(&sd, Path::new("/")).unwrap_err();
        assert!(
            matches!(err, ApplyError::CrossDeviceTransactionDir { .. }),
            "{err:?}"
        );
        // A path whose leaf is not the pinned root fails identity verification.
        let err = create_txn_dir_same_fs(&sd, &host.join("dir")).unwrap_err();
        assert!(matches!(err, ApplyError::RootIdentityChanged), "{err:?}");
    }

    #[test]
    fn noreplace_rename_and_mode_primitives() {
        let (_td, host, sd) = setup();
        let txn = create_txn_dir_same_fs(&sd, &host).unwrap();
        let target = rel("file.txt");
        let parent = open_parent_dir_confined(&sd, &target).unwrap();
        write_txn_file(&txn, "t0", b"new", 0o644).unwrap();
        let err = restore_from_txn(&txn, "t0", &parent, "file.txt", true, &target).unwrap_err();
        assert!(matches!(err, ApplyError::TargetExists { .. }), "{err:?}");
        assert_eq!(std::fs::read(host.join("file.txt")).unwrap(), b"x");
        restore_from_txn(&txn, "t0", &parent, "file.txt", false, &target).unwrap();
        assert_eq!(std::fs::read(host.join("file.txt")).unwrap(), b"new");

        set_file_mode_confined(&parent, "file.txt", 0o755, &target).unwrap();
        assert_eq!(mode_of(&host.join("file.txt")), 0o755);
        let err = set_file_mode_confined(&parent, "link", 0o644, &rel("link")).unwrap_err();
        assert!(matches!(err, ApplyError::SymlinkEscape { .. }), "{err:?}");

        create_dir_confined(&parent, "newdir", &rel("newdir")).unwrap();
        set_dir_mode_confined(&parent, "newdir", 0o755, &rel("newdir")).unwrap();
        assert_eq!(mode_of(&host.join("newdir")), 0o755);
        let err = create_dir_confined(&parent, "newdir", &rel("newdir")).unwrap_err();
        assert!(matches!(err, ApplyError::TargetExists { .. }), "{err:?}");
        rmdir_confined(&parent, "newdir", &rel("newdir")).unwrap();

        symlink_confined(b"file.txt", &parent, "ln2", &rel("ln2")).unwrap();
        assert_eq!(
            std::fs::read_link(host.join("ln2")).unwrap(),
            PathBuf::from("file.txt")
        );
        unlink_file_confined(&parent, "ln2", &rel("ln2")).unwrap();
        let err = unlink_file_confined(&parent, "ln2", &rel("ln2")).unwrap_err();
        assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
        remove_txn_dir(&txn).unwrap();
    }
}
