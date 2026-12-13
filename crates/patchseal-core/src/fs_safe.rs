//! Shared FD-relative safe filesystem primitives (`O_DIRECTORY | O_NOFOLLOW`, `openat2`,
//! pre/post `fstat` integrity checks, cooperative root directory locking).

use std::path::Path;

use crate::error::GateError;
use crate::types::{BaseFile, BaseMeta, DirEntryMeta, DirTarget, RelPath};

/// Owned file-descriptor-backed directory root with recorded `(st_dev, st_ino)` identity.
#[derive(Debug)]
pub struct SafeDir {
    dev: u64,
    ino: u64,
    #[cfg(unix)]
    file: std::fs::File,
}

/// Guard holding an exclusive cooperative advisory lock (`flock(LOCK_EX | LOCK_NB)`) on a target
/// workspace root directory until dropped.
#[derive(Debug)]
pub struct FileLockGuard {
    #[cfg(unix)]
    _file: std::fs::File,
}

impl SafeDir {
    /// Opens an existing directory root with `O_DIRECTORY | O_NOFOLLOW` and records `(st_dev, st_ino)`.
    ///
    /// Fails closed with [`GateError::UnsupportedPlatformPrimitive`] on non-Unix platforms.
    pub fn open_root(path: &Path) -> Result<Self, GateError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let fd = rustix::fs::openat(
                rustix::fs::CWD,
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|err| {
                let io_err = std::io::Error::from(err);
                if io_err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    GateError::SymlinkTraversal(format!(
                        "root path '{}' is a symlink",
                        path.display()
                    ))
                } else {
                    GateError::io(format!("open root '{}'", path.display()), io_err)
                }
            })?;
            let file = std::fs::File::from(fd);
            let fmeta = file
                .metadata()
                .map_err(|e| GateError::io(format!("fstat root '{}'", path.display()), e))?;
            Ok(Self {
                dev: fmeta.dev(),
                ino: fmeta.ino(),
                file,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(GateError::UnsupportedPlatformPrimitive(
                "Unix FD-relative directory confinement is required in v0.1".to_owned(),
            ))
        }
    }

    /// Returns the recorded device identifier (`st_dev`).
    #[must_use]
    pub const fn dev(&self) -> u64 {
        self.dev
    }

    /// Returns the recorded inode identifier (`st_ino`).
    #[must_use]
    pub const fn ino(&self) -> u64 {
        self.ino
    }

    /// Borrows the underlying directory file descriptor on Unix.
    #[cfg(unix)]
    #[must_use]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.file)
    }

    /// Re-verifies via `fstat` that this directory FD still refers to the recorded `(dev, ino)`.
    pub fn verify_identity(&self) -> Result<(), GateError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = self
                .file
                .metadata()
                .map_err(|e| GateError::io("fstat SafeDir identity", e))?;
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return Err(GateError::SourceUnstable(
                    "SafeDir identity changed".to_owned(),
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(GateError::UnsupportedPlatformPrimitive(
                "Unix FD identity verification is required in v0.1".to_owned(),
            ))
        }
    }

    /// Opens a validated subdirectory beneath `self` without following symlinks.
    pub fn open_subdir_nofollow(&self, _rel_path: &RelPath) -> Result<Option<Self>, GateError> {
        Err(GateError::Internal(
            "SafeDir::open_subdir_nofollow is not yet implemented".to_owned(),
        ))
    }

    /// Performs symlink-safe `lstat` relative to `self`.
    pub fn lstat_rel(&self, _rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
        Err(GateError::Internal(
            "SafeDir::lstat_rel is not yet implemented".to_owned(),
        ))
    }

    /// Reads a regular file safely with `O_NOFOLLOW | O_NONBLOCK`, bounded by `max_bytes`,
    /// with pre/post `fstat` checks against FIFO hangs and source TOCTOU (B23).
    pub fn read_file_verified(
        &self,
        _rel_path: &RelPath,
        _max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError> {
        Err(GateError::Internal(
            "SafeDir::read_file_verified is not yet implemented".to_owned(),
        ))
    }

    /// Reads a symbolic link target relative to `self` without following intermediate symlinks.
    pub fn read_link_rel(&self, _rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
        Err(GateError::Internal(
            "SafeDir::read_link_rel is not yet implemented".to_owned(),
        ))
    }

    /// Lists entries directly under `dir` relative to `self` sorted by raw name bytes,
    /// up to `max_entries`.
    pub fn list_dir_rel(
        &self,
        _dir: &DirTarget,
        _max_entries: usize,
    ) -> Result<Vec<DirEntryMeta>, GateError> {
        Err(GateError::Internal(
            "SafeDir::list_dir_rel is not yet implemented".to_owned(),
        ))
    }

    /// Acquires a non-blocking exclusive cooperative lock (`flock(LOCK_EX | LOCK_NB)`) on a
    /// dedicated open file description of this directory root.
    pub fn acquire_root_lock(&self) -> Result<FileLockGuard, GateError> {
        Err(GateError::Internal(
            "SafeDir::acquire_root_lock is not yet implemented".to_owned(),
        ))
    }
}
