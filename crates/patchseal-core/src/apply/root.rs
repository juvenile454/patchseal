//! FD-pinned host target root handle (`ApplyRoot`) with cooperative root locking.

use std::path::{Path, PathBuf};

use crate::error::ApplyError;
use crate::fs_safe::SafeDir;

/// Owned, FD-pinned handle to a host workspace root directory for two-phase application.
#[derive(Debug)]
pub struct ApplyRoot {
    dir: SafeDir,
    root_path: PathBuf,
}

impl ApplyRoot {
    /// Opens an existing host workspace root with `O_DIRECTORY | O_NOFOLLOW` and records
    /// its `(st_dev, st_ino)` identity.
    pub fn open(path: &Path) -> Result<Self, ApplyError> {
        let dir = SafeDir::open_root(path)?;
        Ok(Self {
            dir,
            root_path: path.to_path_buf(),
        })
    }

    /// Borrows the underlying [`SafeDir`] handle.
    #[must_use]
    pub const fn safe_dir(&self) -> &SafeDir {
        &self.dir
    }

    /// Returns the original filesystem path used to open this root (used only to locate the
    /// same-filesystem sibling transaction directory; never used for untrusted relative paths).
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }
}
