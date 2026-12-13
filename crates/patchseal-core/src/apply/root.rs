//! FD-pinned host target root handle (`ApplyRoot`) with cooperative root locking.

use std::path::{Path, PathBuf};

use crate::apply::platform;
use crate::error::{ApplyError, GateError};
use crate::fs_safe::{FileLockGuard, SafeDir};

/// Owned, FD-pinned handle to a host workspace root directory for two-phase application.
#[derive(Debug)]
pub struct ApplyRoot {
    dir: SafeDir,
    root_path: PathBuf,
}

impl ApplyRoot {
    /// Opens an existing host workspace root with `O_DIRECTORY | O_NOFOLLOW` and records
    /// its `(st_dev, st_ino)` identity.
    ///
    /// Fails closed with [`ApplyError::UnsupportedPlatformPrimitive`] when the platform lacks the
    /// required confinement primitives (e.g. Linux without `openat2`, or non-Unix targets). The
    /// trusted root path is canonicalized once and re-verified against the pinned descriptor so
    /// the same-filesystem sibling transaction directory is placed next to the real root.
    pub fn open(path: &Path) -> Result<Self, ApplyError> {
        platform::verify_platform_capabilities()?;
        let dir = SafeDir::open_root(path)?;
        let root_path = resolve_root_path(path, &dir)?;
        Ok(Self { dir, root_path })
    }

    /// Borrows the underlying [`SafeDir`] handle.
    #[must_use]
    pub const fn safe_dir(&self) -> &SafeDir {
        &self.dir
    }

    /// Returns the canonical absolute filesystem path of this root (used only to locate the
    /// same-filesystem sibling transaction directory; never used for untrusted relative paths).
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Re-verifies via `fstat` that the pinned root descriptor still has its recorded
    /// `(st_dev, st_ino)` identity.
    pub(crate) fn verify_identity(&self) -> Result<(), ApplyError> {
        self.dir.verify_identity().map_err(|err| match err {
            GateError::SourceUnstable(_) => ApplyError::RootIdentityChanged,
            other => ApplyError::Gate(other),
        })
    }

    /// Acquires the non-blocking exclusive cooperative root lock (`flock(LOCK_EX | LOCK_NB)`).
    ///
    /// Returns [`ApplyError::LockUnavailable`] if another apply already holds the lock.
    pub(crate) fn acquire_lock(&self) -> Result<FileLockGuard, ApplyError> {
        self.dir.acquire_root_lock().map_err(|err| match err {
            GateError::Io { context, source }
                if source.kind() == std::io::ErrorKind::WouldBlock =>
            {
                ApplyError::LockUnavailable {
                    detail: format!(
                        "{context}: another apply is already in progress on this workspace root"
                    ),
                }
            }
            GateError::SourceUnstable(_) => ApplyError::RootIdentityChanged,
            other => ApplyError::Gate(other),
        })
    }
}

/// Canonicalizes the trusted root path and verifies that it still names the pinned directory.
fn resolve_root_path(path: &Path, dir: &SafeDir) -> Result<PathBuf, ApplyError> {
    let canonical = std::fs::canonicalize(path).map_err(|err| {
        ApplyError::io(
            format!("canonicalize workspace root '{}'", path.display()),
            err,
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(&canonical).map_err(|err| {
            ApplyError::io(
                format!("lstat canonical workspace root '{}'", canonical.display()),
                err,
            )
        })?;
        if !meta.is_dir() || meta.dev() != dir.dev() || meta.ino() != dir.ino() {
            return Err(ApplyError::RootIdentityChanged);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(canonical)
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn open_canonicalizes_and_rejects_symlink_root() {
        let td = tempfile::TempDir::new().unwrap();
        let host = td.path().join("host");
        std::fs::create_dir(&host).unwrap();
        let root = ApplyRoot::open(&host.join(".").join("..").join("host")).unwrap();
        assert_eq!(root.root_path(), std::fs::canonicalize(&host).unwrap());
        root.verify_identity().unwrap();

        std::os::unix::fs::symlink(&host, td.path().join("alias")).unwrap();
        let err = ApplyRoot::open(&td.path().join("alias")).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::SymlinkTraversal(_))),
            "{err:?}"
        );
    }

    #[test]
    fn lock_is_exclusive_across_handles() {
        let td = tempfile::TempDir::new().unwrap();
        let a = ApplyRoot::open(td.path()).unwrap();
        let b = ApplyRoot::open(td.path()).unwrap();
        let guard = a.acquire_lock().unwrap();
        let err = b.acquire_lock().unwrap_err();
        assert!(matches!(err, ApplyError::LockUnavailable { .. }), "{err:?}");
        drop(guard);
        let _guard = b.acquire_lock().unwrap();
    }
}
